# Pi compatibility and security boundary (local pilot)

Tested with `pi 0.99.1`, `uv 0.12.12`, uv-managed CPython `3.12.14`, and `pip-audit 2.10.1` on macOS ARM. The runner requires these exact installed versions; `pyproject.toml` and `uv.lock` pin its Python dependencies. The pilot pins `>=3.12,<3.13` and has **no selected groups or extras**.

`pi --mode json --no-session --no-context-files --no-extensions --no-skills --skill <trusted SKILL.md> --no-approve --tools read,bash,edit,write -- '<prompt>'` is the one-shot invocation. Prompt explicitly begins `/skill:vulnerability-remediation`. JSONL stdout is streamed into a temporary bounded log (12 MiB checked after exit); the runner requires `agent_settled`, an error-free terminal assistant message, and a separately validated final `{assessment, plan}` JSON object. JSON mode's process exit alone does not prove success. The skill is not an authorization layer; output is revalidated. Timeouts kill the Pi process group; a process which escapes that group is not contained by this mechanism. Installed pi may itself perform automatic retries within one reserved runner invocation; the three-call limit counts **CLI invocations**, not model requests/tokens. Model choice and credentials remain in Pi's own configuration.

A one-shot **no-tools** smoke test with the explicit skill returned `agent_settled`, stop reason `stop`, and the requested JSON response. This establishes printless headless invocation and skill routing, **not** that an agent-generated patch or a container sandbox was tested. Routine tests fake agent output and do not call a paid model.

**No enforceable worker isolation for the pi pilot:** Pi runs on the host, with access to its saved provider credentials and files allowed to that OS user. Tests and dependency installation also run on the host; filtering environment variables, temporary HOME, project-trust flags, process groups and path validation are not sandbox boundaries. A malicious package, agent tool, or test could inspect runner state or other host resources; never use this mode on untrusted production repositories. Before unattended use or PR publication, establish a disposable worker with restricted mounts/egress/resources and prove target commands cannot access state, GitHub/model credentials, host Docker socket, or the original checkout. No publisher or Jenkins code is included.

## Docker worker for remediate.py

Added 2026-12-30; Docker was chosen by the operator over `sandbox-exec` and a VM. `remediate.py fix --image IMG` runs every fix, scan and `--check` command in its own `docker run --rm` container. `verify` reuses the image ID recorded in `result.json`. Without `--image`, everything runs on the host as before.

**Threat model:** a malicious package, build script or test tries to read credentials or runner state, change the checkout or evidence, or leave something behind that later runs on the host. Trusted: the operator, the worker image, Docker, host `git`, and the repo's own `.git/config`.

| Boundary | How it is enforced | Shown by `tests/test_worker.py` |
| --- | --- | --- |
| Host env, home, evidence dir, Docker socket | Not passed or mounted | Probe finds none of them |
| Original checkout and `.git` | Worker gets a copy of tracked and non-ignored files, without `.git` | Not visible; edits to the copy do not reach the host |
| What comes back | Only fix steps, only regular files with the ecosystem's manifest/lock names; symlinks, special files and other tracked edits give `out-of-scope-change` | Five hostile variants escalate and leave the checkout clean |
| Host git hooks | Disabled for the runner's git calls | Hook does not fire on commit |
| Privileges | Your non-root uid, no capabilities, `no-new-privileges` | Read from `/proc/self/status` |
| Resources and children | 4 GB memory, 2 CPUs, 1024 processes; child processes die with the container | Read from cgroup files; `setsid` child is gone |

Reproduce (the tests **skip** if the image is missing):

```sh
docker build -t remediation-worker:uv - < skills/vulnerability-remediation/examples/worker.Dockerfile
uv run --locked pytest tests/test_worker.py -rs
```

The end-to-end test fixes the fixture's real urllib3 advisory (2.0.6 to 2.8.0) using live PyPI and OSV data. Only the uv image has been exercised; npm, Maven, Go and Cargo in a worker are untested.

**Still open:**
- **Network egress is unrestricted.** Installs need registries, so worker code can send the repo's source out and may reach services on the host or local network. An egress allowlist is not built.
- No time limit and no disk quota: a hanging or disk-filling command must be stopped by the operator.
- The escalation agent and its edits run on the host; only `verify`'s checks and scans are contained.
- Checks that need `.git`, ignored files such as `.env`, or submodule contents will not find them in the worker.
- A container shares a kernel with its Docker host; this is weaker than a dedicated VM.

Sources: local `pi --help`, [Pi CLI](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/cli.md), [JSON events](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/json.md), [Pi security](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/security.md), and [pip-audit README](https://github.com/pypa/pip-audit/blob/main/README.md).
