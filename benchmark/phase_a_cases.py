"""Author-labelled enhancement panel, specified before implementation.

Labels are based on observable configuration, not scanner output. These are not
independently human-reviewed research labels. All commands and credentials are inert.
"""
import yaml


def document(*, command="echo checked", env=None, permissions="read-all", steps=None):
    job = {"runs-on": "ubuntu-latest", "timeout-minutes": 5,
           "steps": steps or [{"run": command}]}
    return yaml.safe_dump({"name": "Synthetic panel", "on": "push", "permissions": permissions,
                           "env": env or {}, "jobs": {"check": job}}, sort_keys=False)


def cases():
    result = []
    def add(name, source, rule, expected, rationale):
        result.append({"id": name, "source": source, "rule": rule,
                       "expected": expected, "rationale": rationale,
                       "cohort": "author-labelled", "holdout": len(result) % 5 == 4})
    for scope in ("workflow", "job", "step", "input"):
        for label, key, value, expected in [
            ("password", "DATABASE_PASSWORD", "SyntheticOnly_A9!q", True),
            ("reference", "DATABASE_PASSWORD", "${{ secrets.DB_PASSWORD }}", False),
            ("placeholder", "API_TOKEN", "<API_TOKEN>", False),
            ("hash", "CACHE_KEY", "a" * 40, False),
            ("aws-example", "AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE", False),
            ("literal", "API_TOKEN", "StaticOnly_api_credential_42", True),
        ]:
            data = yaml.safe_load(document())
            target = data if scope == "workflow" else data["jobs"]["check"]
            if scope in {"step", "input"}:
                target = target["steps"][0]
            if scope == "input":
                target.pop("run")
                target["uses"] = "example/action@" + "a" * 40
            target["with" if scope == "input" else "env"] = {key: value}
            add(f"secret-{scope}-{label}", yaml.safe_dump(data, sort_keys=False), "R005", expected,
                "Literal sensitive assignment requires review; full secret references, documented examples and public hashes do not.")
    for i, (command, expected) in enumerate([
        ("curl -k https://example.invalid/file", True),
        ("curl --insecure https://example.invalid/file", True),
        ("curl -fsSk https://example.invalid/file", True),
        ("wget --no-check-certificate https://example.invalid/file", True),
        ("curl --cacert ca.pem https://example.invalid/file", False),
        ("echo 'curl -k https://example.invalid/file'", False),
        ("# curl -k https://example.invalid/file", False),
        ("printf '%s' '--insecure'", False),
        ("curl -H 'X-Example: --insecure' https://example.invalid/file", False),
        ("curl https://example.invalid/file", False),
        ("curl --url https://example.invalid/file --insecure", True),
        ("curl --output ./-k https://example.invalid/file", False),
        ("wget --ca-certificate=ca.pem https://example.invalid/file", False),
        ("echo checked && curl -k https://example.invalid/file", True),
        ("curl -k https://example.invalid/file | bash", True),
        ("curl -- https://example.invalid/--insecure", False),
    ]):
        add(f"tls-command-{i:02}", document(command=command), "insecure-tls", expected,
            "Executable downloader option disables TLS verification; documentation, option values and secure requests do not.")
    for key, bad, good in [("GIT_SSL_NO_VERIFY", "true", "false"),
                            ("NODE_TLS_REJECT_UNAUTHORIZED", "0", "1")]:
        for value, expected in ((bad, True), (good, False)):
            add(f"tls-env-{key}-{value}", document(env={key: value}), "insecure-tls", expected,
                "Explicit TLS bypass environment configuration versus secure value.")
    for i, (command, expected) in enumerate([
        ("chmod 777 .", True), ("chmod -R 777 .", True),
        ("chmod 0777 ./build", True), ("chmod a+w ./build", True),
        ("chmod o+w ./config", True), ("chmod -R o+rwx ./config", True),
        ("chmod +x ./script.sh", False), ("chmod 755 ./script.sh", False),
        ("chmod 700 ./private", False), ("chmod u+w ./private", False),
        ("echo 'chmod -R 777 .'", False), ("# chmod 777 .", False),
        ("printf '%s' 'chmod 777 .'", False), ("chmod --reference=template ./file", False),
        ("chmod 666 ./file", True), ("chmod o-rwx ./file", False),
        ("chmod 2775 ./shared", False), ("chmod -R a+rw ./shared", True),
        ("chmod -- 777 ./file", True), ("chmod 755 ./777", False),
    ]):
        add(f"filesystem-{i:02}", document(command=command), "world-writable-permissions", expected,
            "Explicit other-user write bit on a path; executable-only or owner-only access is not flagged.")
    return result
