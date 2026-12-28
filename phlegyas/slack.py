"""
SlackApprovalService — production-grade Slack escalation for phlegyas.

Extracted and hardened from examples/slack_integration.py.

Setup:
    1. Create a Slack App at https://api.slack.com/apps
    2. Enable Socket Mode (for interactive buttons)
    3. Add Bot Token Scopes: chat:write, users:read
    4. Install app to workspace
    5. Set environment variables:
       - SLACK_BOT_TOKEN=xoxb-your-bot-token
       - SLACK_APP_TOKEN=xapp-your-app-token (for Socket Mode)
       - SLACK_APPROVAL_CHANNEL=approvals (channel name, without #)

Usage:
    if SlackApprovalService.is_available():
        slack = SlackApprovalService()
        slack.start_background()

        decision = await slack.request_approval(
            tool_name="Bash",
            input_data={"command": "curl -X DELETE https://api.prod.com/users/123"},
            reasoning="DELETE to production API without context",
        )

        if decision == "allow":
            ...  # approved
        else:
            ...  # denied or timed out

        slack.close()
"""

import asyncio
import json
import logging
import os
import threading
from datetime import UTC, datetime
from typing import Any

from phlegyas.sanitize import mask_for_approval, sanitize_value

logger = logging.getLogger(__name__)

# Slack allows 3000 characters in a text object and 150 in a header.
INPUT_MAX_CHARS = 2900
REASONING_MAX_CHARS = 1000
TOOL_NAME_MAX_CHARS = 100
# What decides the risk is shown first, whatever order the agent sent it in.
FIRST_KEYS = ("command", "file_path", "notebook_path", "url")


def _plain(text: str) -> dict[str, Any]:
    """Text Slack shows as written: agent-chosen text must not be able to add formatting."""
    return {"type": "plain_text", "text": text, "emoji": False}


# Soft imports — slack_sdk is optional
try:
    from slack_sdk import WebClient
    from slack_sdk.errors import SlackApiError
    from slack_sdk.socket_mode import SocketModeClient
    from slack_sdk.socket_mode.request import SocketModeRequest
    from slack_sdk.socket_mode.response import SocketModeResponse

    _SLACK_SDK_AVAILABLE = True
except ImportError:  # pragma: no cover
    _SLACK_SDK_AVAILABLE = False


class SlackApprovalService:
    """
    Handles permission approval escalation via Slack with interactive buttons.

    Thread-safety notes:
    - ``pending_approvals`` is guarded by ``_lock`` for all mutations.
    - ``_handle_interaction`` runs in the Slack SDK's thread; it resolves
      asyncio Futures via ``loop.call_soon_threadsafe`` to avoid race conditions.
    - ``start_background`` is idempotent; repeated calls are safe.
    """

    @classmethod
    def is_available(cls) -> bool:
        """
        Return True if both Slack tokens are present in the environment.

        Callers should check this before constructing an instance.
        """
        return bool(
            _SLACK_SDK_AVAILABLE and os.getenv("SLACK_BOT_TOKEN") and os.getenv("SLACK_APP_TOKEN")
        )

    def __init__(
        self,
        bot_token: str | None = None,
        app_token: str | None = None,
        approval_channel: str | None = None,
        timeout_seconds: int = 300,
    ):
        """
        Initialize the Slack approval service.

        Args:
            bot_token: Slack Bot Token (xoxb-...). Defaults to SLACK_BOT_TOKEN env var.
            app_token: Slack App Token (xapp-...) for Socket Mode. Defaults to SLACK_APP_TOKEN.
            approval_channel: Channel name (without #). Defaults to SLACK_APPROVAL_CHANNEL
                              or "approvals".
            timeout_seconds: Default seconds to wait before auto-denying (default: 300).

        Note:
            Callers should check ``SlackApprovalService.is_available()`` before
            constructing. ``__init__`` will assert that tokens are present but will
            not raise a user-friendly error — that is the responsibility of
            ``is_available()``.
        """
        if not _SLACK_SDK_AVAILABLE:
            raise RuntimeError(
                "slack-sdk is not installed. Install phlegyas with: pip install phlegyas[slack]"
            )

        self.bot_token = bot_token or os.getenv("SLACK_BOT_TOKEN")
        self.app_token = app_token or os.getenv("SLACK_APP_TOKEN")
        self.approval_channel = approval_channel or os.getenv("SLACK_APPROVAL_CHANNEL", "approvals")
        self.timeout_seconds = timeout_seconds

        if not self.bot_token:
            raise ValueError(
                "SLACK_BOT_TOKEN is required. Check is_available() before constructing."
            )
        if not self.app_token:
            raise ValueError(
                "SLACK_APP_TOKEN is required. Check is_available() before constructing."
            )

        # Slack SDK clients
        self.web_client: WebClient = WebClient(token=self.bot_token)
        self.socket_client: SocketModeClient = SocketModeClient(
            app_token=self.app_token, web_client=self.web_client
        )

        # {message_ts: (asyncio.Future[str], asyncio.AbstractEventLoop)} — guarded by _lock
        self.pending_approvals: dict[str, tuple[asyncio.Future, asyncio.AbstractEventLoop]] = {}
        self._lock = threading.Lock()

        # Blocks posted per message_ts — cached for _update_message_with_decision
        self._posted_blocks: dict[str, list[dict[str, Any]]] = {}

        # Idempotency guard for start_background()
        self._started = False
        self._start_lock = threading.Lock()

        # Register Socket Mode handler
        self.socket_client.socket_mode_request_listeners.append(self._handle_interaction)

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start_background(self) -> None:
        """
        Spawn a daemon thread running the Socket Mode client.

        Idempotent — calling more than once is safe.
        """
        with self._start_lock:
            if self._started:
                return

            thread = threading.Thread(
                target=self._run_socket_client,
                name="phlegyas-slack-socket",
                daemon=True,
            )
            thread.start()
            self._started = True
            logger.info("Slack Socket Mode client started in background thread.")

    def _run_socket_client(self) -> None:
        """Entry point for the Socket Mode daemon thread."""
        try:
            self.socket_client.connect()
        except Exception:
            logger.exception("Slack Socket Mode client encountered an error.")

    def close(self) -> None:
        """
        Gracefully tear down the Socket Mode connection.

        Any pending approvals are denied before shutdown.
        """
        logger.info("Closing Slack Socket Mode client...")

        # Deny any approvals still waiting
        with self._lock:
            pending = dict(self.pending_approvals)

        for _ts, (future, loop) in pending.items():
            if not future.done():
                loop.call_soon_threadsafe(
                    lambda f=future: f.set_result("deny") if not f.done() else None
                )

        try:
            self.socket_client.close()
        except Exception:
            logger.exception("Error while closing Slack Socket Mode client.")

        self._started = False

    # ------------------------------------------------------------------
    # Approval request
    # ------------------------------------------------------------------

    async def request_approval(
        self,
        tool_name: str,
        input_data: dict[str, Any],
        reasoning: str,
        category: str = "high_risk",
        timeout_seconds: int | None = None,
    ) -> str:
        """
        Send an interactive approval request to Slack and await a human decision.

        Args:
            tool_name: Tool requesting permission (e.g. "Bash", "Edit").
            input_data: Tool parameters.
            reasoning: AI reasoning for escalation.
            category: Risk category ("benign", "moderate_risk", "high_risk", "critical").
            timeout_seconds: Override default timeout. Falls back to self.timeout_seconds.

        Returns:
            "allow" if the human approved, "deny" if denied or timed out, "not_shown" if
            the call can't be shown in full: it is posted without buttons, and nobody is waited for.
        """
        timeout = timeout_seconds if timeout_seconds is not None else self.timeout_seconds
        message_ts: str | None = None

        try:
            blocks = self._build_approval_blocks(tool_name, input_data, reasoning, category)

            response = self.web_client.chat_postMessage(
                channel=self.approval_channel,
                blocks=blocks,
                text="Permission Request",
            )
            message_ts = response["ts"]
            logger.info("Sent approval request to Slack: ts=%s", message_ts)

            if not any(b.get("block_id") == "approval_actions" for b in blocks):
                return "not_shown"

            # Cache the blocks for _update_message_with_decision
            self._posted_blocks[message_ts] = blocks

            loop = asyncio.get_running_loop()
            approval_future: asyncio.Future[str] = loop.create_future()

            with self._lock:
                self.pending_approvals[message_ts] = (approval_future, loop)

            try:
                decision = await asyncio.wait_for(approval_future, timeout=timeout)
                logger.info("Approval decision received: %s (ts=%s)", decision, message_ts)
                self._update_message_with_decision(message_ts, decision)
                return decision

            except TimeoutError:
                logger.warning("Approval request timed out after %ss (ts=%s)", timeout, message_ts)
                self._update_message_with_decision(message_ts, "timeout")
                return "deny"

            finally:
                with self._lock:
                    self.pending_approvals.pop(message_ts, None)
                self._posted_blocks.pop(message_ts, None)

        except SlackApiError as exc:
            logger.error("Slack API error during request_approval: %s", exc.response.get("error"))
            return "deny"

        except Exception:
            logger.exception("Unexpected error during request_approval")
            return "deny"

    # ------------------------------------------------------------------
    # Notify (fire-and-forget)
    # ------------------------------------------------------------------

    async def notify_pending(
        self,
        tool_name: str,
        input_data: dict[str, Any],
        reasoning: str,
        category: str,
        request_id: str,
    ) -> None:
        """
        Post a Slack notification about a pending approval without awaiting a response.

        The message includes the request_id in a context block so operators can
        correlate it with the phlegyas ``submit_approval`` tool.

        This method never raises — all errors are swallowed and logged.

        Args:
            tool_name: Tool requesting permission.
            input_data: Tool parameters.
            reasoning: AI reasoning for escalation.
            category: Risk category.
            request_id: Opaque identifier for the pending approval record.
        """
        try:
            blocks = self._build_approval_blocks(tool_name, input_data, reasoning, category)

            # Replace the action buttons block with a read-only context block
            blocks = [b for b in blocks if b.get("block_id") != "approval_actions"]

            blocks.append(
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": (
                                f"*Request ID:* `{request_id}`  |  "
                                "Use `submit_approval` to approve or deny."
                            ),
                        }
                    ],
                }
            )

            self.web_client.chat_postMessage(
                channel=self.approval_channel,
                blocks=blocks,
                text=f"Pending approval notification — request_id: {request_id}",
            )
            logger.info("Sent pending-approval notification to Slack (request_id=%s)", request_id)

        # One line, no traceback: the guardrail hook calls this on every block,
        # so a dead token (e.g. `account_inactive`) must not spam a stack trace.
        except SlackApiError as exc:
            logger.warning(
                "Slack notification not sent (request_id=%s): %s",
                request_id,
                exc.response.get("error"),
            )

        except Exception as exc:
            logger.warning(
                "Slack notification not sent (request_id=%s): %s: %s",
                request_id,
                type(exc).__name__,
                exc,
            )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _build_approval_blocks(
        self,
        tool_name: str,
        input_data: dict[str, Any],
        reasoning: str,
        category: str,
    ) -> list[dict[str, Any]]:
        """Build a Slack Block Kit message, with Approve/Deny buttons if it shows the whole call."""

        risk_emoji = {
            "benign": "✅",
            "moderate_risk": "⚠️",
            "high_risk": "🚨",
            "critical": "🔴",
        }.get(category, "❓")

        input_data, hidden, may_hide_code = mask_for_approval(input_data)
        reasoning = sanitize_value(reasoning)

        # ASCII JSON: characters that could reorder or hide text appear as \uXXXX.
        ordered = {k: input_data[k] for k in FIRST_KEYS if k in input_data} | input_data
        input_str = json.dumps(ordered, indent=2, default=str)
        cut = len(input_str) > INPUT_MAX_CHARS or len(tool_name) > TOOL_NAME_MAX_CHARS
        if len(input_str) > INPUT_MAX_CHARS:
            input_str = input_str[: INPUT_MAX_CHARS - 3] + "..."
        tool_name = tool_name[:TOOL_NAME_MAX_CHARS]

        timestamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

        if cut:
            footer = "Too long to show here in full, so it can't be approved in Slack."
        elif may_hide_code:
            footer = "A hidden secret may contain a command, so it can't be approved in Slack."
        else:
            footer = f"⏱️ Auto-denies in {self.timeout_seconds // 60} minutes | {timestamp}"
            if hidden:
                footer += " | Secrets are hidden as ***REDACTED***"

        blocks: list[dict[str, Any]] = [
            {"type": "header", "text": _plain(f"{risk_emoji} Permission Request: {tool_name}")},
            {"type": "divider"},
            {
                "type": "section",
                "fields": [_plain(f"Tool:\n{tool_name}"), _plain(f"Risk Category:\n{category}")],
            },
            {
                "type": "section",
                "block_id": "approval_input",
                "expand": True,  # else Slack may fold the end behind "See more"
                "text": _plain(f"Input:\n{input_str}"),
            },
            {"type": "section", "text": _plain(f"Reasoning:\n{reasoning[:REASONING_MAX_CHARS]}")},
            {"type": "divider"},
        ]
        if not cut and not may_hide_code:
            blocks.append(
                {
                    "type": "actions",
                    "block_id": "approval_actions",
                    "elements": [
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "✅ Approve"},
                            "style": "primary",
                            "value": "allow",
                            "action_id": "approve_permission",
                        },
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "❌ Deny"},
                            "style": "danger",
                            "value": "deny",
                            "action_id": "deny_permission",
                        },
                    ],
                }
            )
        blocks.append({"type": "context", "elements": [_plain(footer)]})
        return blocks

    def _handle_interaction(self, client: "SocketModeClient", req: "SocketModeRequest") -> None:
        """
        Handle Slack interactive button clicks.

        Runs in the Slack SDK's thread. Resolves asyncio Futures via
        ``call_soon_threadsafe`` to avoid cross-thread Future mutation.
        """
        # Acknowledge immediately
        response = SocketModeResponse(envelope_id=req.envelope_id)
        client.send_socket_mode_response(response)

        if req.type != "interactive":
            return
        if req.payload.get("type") != "block_actions":
            return

        payload = req.payload
        message_ts: str = payload["message"]["ts"]
        actions: list[dict] = payload.get("actions", [])

        if not actions:
            return

        action = actions[0]
        if action.get("action_id") not in ("approve_permission", "deny_permission"):
            return

        decision: str = action["value"]  # "allow" or "deny"
        user_id: str = payload["user"]["id"]

        logger.info(
            "User %s decided: %s for message ts=%s",
            user_id,
            decision,
            message_ts,
        )

        with self._lock:
            entry = self.pending_approvals.get(message_ts)

        if entry is not None:
            future, loop = entry
            if not future.done():
                loop.call_soon_threadsafe(
                    lambda f=future, d=decision: f.set_result(d) if not f.done() else None
                )

    def _update_message_with_decision(self, message_ts: str, decision: str) -> None:
        """Update the Slack message to show the final decision (approve/deny/timeout)."""

        decision_text = {
            "allow": "✅ *APPROVED*",
            "deny": "❌ *DENIED*",
            "timeout": "⏱️ *TIMED OUT* (auto-denied)",
        }.get(decision, "❓ *UNKNOWN*")

        timestamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

        try:
            original_blocks = self._posted_blocks.get(message_ts)
            if not original_blocks:
                return

            # Strip the action buttons
            updated_blocks = [b for b in original_blocks if b.get("block_id") != "approval_actions"]

            # Insert decision banner just after the header
            updated_blocks.insert(
                1,
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"{decision_text} at {timestamp}"},
                },
            )

            self.web_client.chat_update(
                channel=self.approval_channel,
                ts=message_ts,
                blocks=updated_blocks,
            )

        except Exception:
            logger.exception(
                "Failed to update message ts=%s with decision %s", message_ts, decision
            )
