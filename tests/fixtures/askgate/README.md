Compiled test policies for `tests/test_askgate*.py`. Rebuild after editing a `.rego`:

    opa build -t wasm -e phlegyas/askgate/covers -e phlegyas/askgate/rules_for_role rules.rego -o /tmp/b.tgz
    tar -xzf /tmp/b.tgz -O /policy.wasm > rules.wasm
    # same for builtin.rego -> builtin.wasm (a module that needs a host built-in; must be refused)
