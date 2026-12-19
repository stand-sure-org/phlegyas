# Standing rules for the ask-gate (example). Build, then pin with phlegyas-rules:
#   opa build -t wasm -e phlegyas/askgate/covers -e phlegyas/askgate/rules_for_role \
#       examples/askgate-rules.rego -o /tmp/askgate.tar.gz
#   phlegyas-rules build /tmp/askgate.tar.gz > /tmp/trusted.json   # then sudo install
#
# Input to both entry points: {"role": {"kind", "repo", "github_repo"}, ...}.
#   covers         + "question_class", optional "action" {argv, github_repo}: ids of covering rules (a set).
#   rules_for_role : the texts of the rules for this role (injected at session start).
# Host built-ins (http.send and the like) are refused: keep rules to plain data and comparisons.
package phlegyas.askgate

rules := {
	"merge-own-pr-phlegyas": {
		"class": "merge_own_pr_green",
		"kinds": {"interactive"},
		"repos": {"stand-sure-org/phlegyas"},
		"text": "In stand-sure-org/phlegyas you may merge your own PR once CI is green and the review bot approved.",
	},
	"continue-approved-plan": {
		"class": "continue_approved_plan",
		"kinds": {"interactive", "unattended"},
		"repos": {"stand-sure-org/phlegyas", "example-org/example-repo"},
		"text": "When the next step of a plan the human approved is clear, start it without asking.",
	},
}

# The repo an action targets (gh pr merge -R owner/name) wins over the session's own repo:
# a rule for this repo must not cover a merge the session aims at another one.
target_repo := input.action.github_repo if {
	input.action.github_repo
} else := input.role.github_repo

applies(r, repo) if {
	input.role.kind in r.kinds
	repo in r.repos
}

covers contains id if {
	some id, r in rules
	r.class == input.question_class
	applies(r, target_repo)
}

rules_for_role := [r.text | some r in rules; applies(r, input.role.github_repo)]
