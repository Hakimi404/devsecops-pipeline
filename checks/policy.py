"""Security rules as code for the Dockerfile, the Kubernetes files and the GitHub workflows.

python -m checks.policy
"""

import re
import sys
from pathlib import Path

import yaml

WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "Job"}


def check_dockerfile(text):
    lines = [line.strip() for line in text.replace("\\\n", " ").splitlines() if line.strip() and not line.lstrip().startswith("#")]
    stages, users = set(), []
    for line in lines:
        word, _, rest = line.partition(" ")
        if word.upper() == "FROM":
            parts = [part for part in rest.split() if not part.startswith("--")]
            if parts[0] not in stages and "@sha256:" not in parts[0]:
                yield "base image {0} is not pinned with a digest".format(parts[0])
            if len(parts) == 3:
                stages.add(parts[2])
            users = []      # a new stage starts as root again
        elif word.upper() == "USER":
            users.append(rest.split(":")[0].strip())
        elif word.upper() == "ADD":
            yield "use COPY instead of ADD"
        elif word.upper() in ("ENV", "ARG"):
            for name in re.findall(r"(\w+)=", rest) or rest.split()[:1]:
                # TOKEN_FILE is fine: it only says where the secret will be
                if re.search(r"(?i)password|secret|token|api_?key", name) and not name.upper().endswith("_FILE"):
                    yield "{0} may put a secret into the image".format(name)
    if not users or users[-1] in ("root", "0"):
        yield "the container runs as root"


def check_kubernetes(documents):
    documents = [document for document in documents if document]
    workloads = [document for document in documents if document["kind"] in WORKLOADS]
    for document in workloads:
        name, spec = document["metadata"]["name"], document["spec"]["template"]["spec"]
        if spec.get("automountServiceAccountToken") is not False:
            yield name + ": automountServiceAccountToken must be false"
        for key in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(key):
                yield "{0}: {1} is not allowed".format(name, key)
        if any("hostPath" in volume for volume in spec.get("volumes", [])):
            yield name + ": hostPath volumes are not allowed"
        for container in spec["containers"] + spec.get("initContainers", []):
            where = "{0}/{1}: ".format(name, container["name"])
            context = {**spec.get("securityContext", {}), **container.get("securityContext", {})}
            for key, wanted in (("runAsNonRoot", True), ("allowPrivilegeEscalation", False), ("readOnlyRootFilesystem", True)):
                if context.get(key) is not wanted:
                    yield "{0}{1} must be {2}".format(where, key, str(wanted).lower())
            if context.get("privileged"):
                yield where + "privileged is not allowed"
            if "ALL" not in context.get("capabilities", {}).get("drop", []):
                yield where + "all capabilities must be dropped"
            if context.get("seccompProfile", {}).get("type") != "RuntimeDefault":
                yield where + "seccompProfile must be RuntimeDefault"
            if not {"cpu", "memory"} <= set(container.get("resources", {}).get("limits", {})):
                yield where + "cpu and memory limits are missing"
            tag = container["image"].rsplit("/", 1)[-1].partition(":")[2]
            if "@sha256:" not in container["image"] and tag in ("", "latest"):
                yield where + "the image needs a fixed version"
            for variable in container.get("env", []):
                if "value" in variable and re.search(r"(?i)password|secret|token$|api_?key", variable["name"]):
                    yield "{0}{1} must come from a Secret".format(where, variable["name"])
    if workloads and not any(document["kind"] == "NetworkPolicy" for document in documents):
        yield "a NetworkPolicy is missing"


def check_workflow(workflow):
    events = workflow.get("on", workflow.get(True, {}))     # YAML 1.1 reads the word "on" as True
    if "pull_request_target" in events:
        yield "pull_request_target gives foreign code access to secrets"
    if workflow.get("permissions") != {"contents": "read"}:
        yield "the workflow must start with permissions: contents: read"
    for name, job in workflow["jobs"].items():
        for step in [job, *job.get("steps", [])]:
            uses = step.get("uses", "")
            if uses and not uses.startswith("./") and not re.search(r"@[0-9a-f]{40}$", uses):
                yield "{0}: {1} is not pinned to a commit".format(name, uses)
            # Text from an issue or pull request could contain shell commands
            if re.search(r"\$\{\{\s*github\.(event\.|head_ref)", str(step.get("run", ""))):
                yield "{0}: foreign text is used directly in a shell command".format(name)


def check_all(root=Path(".")):
    """All broken rules as (file, message)."""
    found = []
    for path in sorted(root.glob("Dockerfile*")):
        found += [(path, message) for message in check_dockerfile(path.read_text(encoding="utf-8"))]
    for path in sorted((root / "deploy").glob("*.y*ml")):
        found += [(path, message) for message in check_kubernetes(yaml.safe_load_all(path.read_text(encoding="utf-8")))]
    for path in sorted((root / ".github" / "workflows").glob("*.y*ml")):
        found += [(path, message) for message in check_workflow(yaml.safe_load(path.read_text(encoding="utf-8")))]
    return found


if __name__ == "__main__":
    problems = check_all()
    for file, problem in problems:
        print("{0}: {1}".format(file, problem))
    print("{0} rules broken".format(len(problems)))
    sys.exit(1 if problems else 0)
