#!/usr/bin/env bash
# Run as the ordinary GitHub-hosted runner user, after explicit authorization.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_EVENT_NAME:-}" == workflow_dispatch &&
   "${GITHUB_REPOSITORY:-}" == ayushrr-69/AgentGuard &&
   "${GITHUB_REF:-}" == refs/heads/master &&
   "${AUTHORIZE_PRIVILEGED:-}" == true && "$(id -u)" != 0 ]]
[[ "${REVIEWED_SHA:-}" =~ ^[0-9a-f]{40}$ && "$REVIEWED_SHA" == "${GITHUB_SHA:-}" ]]
case "${PROFILE:-}" in debug|asan|tsan) ;; *) exit 1 ;; esac
repo=$(pwd -P)
[[ "$(git rev-parse HEAD)" == "$REVIEWED_SHA" ]]
git diff --quiet
git diff --cached --quiet
src="$repo/scripts"
owner=$(id -u)
build="/home/runner/agentguard-build/$PROFILE"
source_hash() { git -C "$repo" show "$REVIEWED_SHA:scripts/$1" | sha256sum | cut -d' ' -f1; }
stage_sha=$(source_hash m5c_stage.py)
setup_sha=$(source_hash m5c_setup.py)
verify_sha=$(source_hash m5c_verify.py)
common_sha=$(source_hash m5c_common.py)
client_code_sha=$(source_hash m5c_client.py)
server_sha=$(sha256sum "$build/agentguard_server" | cut -d' ' -f1)
client_sha=$(sha256sum "$build/agentguard_client" | cut -d' ' -f1)
mcp_sha=$(sha256sum "$build/agentguard_mcp_server" | cut -d' ' -f1)
cd /
read -r -d '' launcher <<'PY' || true
import hashlib,os,re,stat,sys
path,digest,common=sys.argv[1:4]
directory,name=os.path.split(path)
if not re.fullmatch(r"/run/agentguard-m5c-review-[a-z0-9_]{8}",directory) or name not in ("m5c_setup.py","m5c_verify.py","m5c_stage.py"): sys.exit(1)
flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
fd=os.open("/",flags)
for part in directory[1:].split("/"):
    child=os.open(part,flags,dir_fd=fd); os.close(fd); fd=child
    s=os.fstat(fd)
    if s.st_uid!=0 or s.st_mode&0o022: sys.exit(1)
if stat.S_IMODE(os.fstat(fd).st_mode)!=0o700: sys.exit(1)
def checked(n,h):
    f=os.open(n,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd); s=os.fstat(f)
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_nlink!=1 or stat.S_IMODE(s.st_mode)!=0o400 or s.st_size>131072: sys.exit(1)
    with os.fdopen(f,"rb") as stream: b=stream.read(131073)
    if len(b)>131072 or hashlib.sha256(b).hexdigest()!=h: sys.exit(1)
    return b
checked("m5c_common.py",common); code=checked(name,digest); os.close(fd)
sys.argv=[path]+sys.argv[4:]
exec(compile(code,path,"exec"),{"__name__":"__main__","__file__":path})
PY
root_run() {
  /usr/bin/sudo -n /usr/bin/env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C \
    /usr/bin/python3 -I -S -B -c "$launcher" "$1" "$2" "$common_sha" "${@:3}"
}
provisioned=false
provision_started=false
isolation_clean=false
stage=
stage_created=false
sdk=/var/lib/agentguard-m5c-sdk
sdk_created=false
sdk_identity=
sdk_owned=false
finish() {
  result=$?
  trap - EXIT
  set +e
  if [[ "$provisioned" == true ]]; then
    if root_run "$stage/m5c_setup.py" "$setup_sha" cleanup; then
      isolation_clean=true
      for name in ag-m5c-server ag-m5c-client ag-m5c-peer; do
        getent passwd "$name" >/dev/null && { result=1; isolation_clean=false; }
        getent group "$name" >/dev/null && { result=1; isolation_clean=false; }
      done
      [[ ! -e /var/lib/agentguard-m5c && ! -L /var/lib/agentguard-m5c ]] || { result=1; isolation_clean=false; }
      root_run "$stage/m5c_stage.py" "$stage_sha" --remove-stage "$stage" || { result=1; isolation_clean=false; }
      [[ ! -e "$stage" && ! -L "$stage" ]] || { result=1; isolation_clean=false; }
      if [[ "$isolation_clean" == true ]]; then
        echo "Runtime, accounts and stage absence verified"
      else
        echo "Runtime or stage absence checks failed" >&2
      fi
    else
      echo "Cleanup refused; preserve state for manual inspection" >&2
      result=1
    fi
  elif [[ "$provision_started" == true ]]; then
    echo "Provisioning did not complete; preserve staged state for inspection" >&2
    result=1
  elif [[ "$stage_created" == true ]]; then
    if root_run "$stage/m5c_stage.py" "$stage_sha" --remove-stage "$stage" &&
       [[ ! -e "$stage" && ! -L "$stage" ]]; then
      echo "Unused stage removed; stage absence verified"
    else
      echo "Unused stage cleanup failed; preserve for inspection" >&2
      result=1
    fi
  else
    echo "Synthetic provisioning not started; no recorded stage"
  fi
  if [[ "$provision_started" != true ]]; then
    if [[ ! -e /var/lib/agentguard-m5c && ! -L /var/lib/agentguard-m5c ]]; then
      echo "Runtime absence verified; provisioning not started"
    else
      echo "Runtime exists before provisioning; left untouched" >&2
      result=1
    fi
  fi
  if [[ "$sdk_created" == true ]]; then
    if [[ -z "$sdk_identity" || "$(stat -c '%d:%i' -- "$sdk")" != "$sdk_identity" || -L "$sdk" ]]; then
      echo "SDK root identity changed; preserve for inspection" >&2
      result=1
    elif [[ "$provision_started" == true && "$isolation_clean" != true ]]; then
      echo "SDK retained after incomplete cleanup" >&2
      result=1
    elif [[ "$sdk_owned" == true ]]; then
      if /usr/bin/python3 -I -B "$src/m5c_prepare_sdk.py" --clean "$sdk_identity" &&
         /usr/bin/sudo -n /usr/bin/rmdir -- "$sdk"; then
        if [[ ! -e "$sdk" && ! -L "$sdk" ]]; then
          echo "SDK cleanup complete; SDK absence verified"
        else
          echo "SDK absence check failed" >&2
          result=1
        fi
      else
        echo "SDK cleanup refused; preserve for inspection" >&2
        result=1
      fi
    else
      if /usr/bin/sudo -n /usr/bin/rmdir -- "$sdk" && [[ ! -e "$sdk" && ! -L "$sdk" ]]; then
        echo "Empty SDK root removed; SDK absence verified"
      else
        echo "Empty SDK cleanup failed" >&2
        result=1
      fi
    fi
  elif [[ ! -e "$sdk" && ! -L "$sdk" ]]; then
    echo "SDK absence verified; no SDK root created"
  else
    echo "SDK root exists without recorded creation; left untouched" >&2
    result=1
  fi
  exit "$result"
}
trap finish EXIT
/usr/bin/python3 -I -B "$src/m5c_prepare_sdk.py" --check-parent
/usr/bin/sudo -n /usr/bin/mkdir -m 0755 -- "$sdk"
sdk_created=true
sdk_identity=$(stat -c '%d:%i' -- "$sdk")
/usr/bin/sudo -n /usr/bin/chown -- "$owner:$(id -g)" "$sdk"
sdk_owned=true
umask 022
/usr/bin/python3 -I -B "$src/m5c_prepare_sdk.py" "$sdk"
stage=$(/usr/bin/cat "$src/m5c_stage.py" | /usr/bin/sudo -n /usr/bin/env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C \
  /usr/bin/python3 -I -S -B -c 'import hashlib,sys; b=sys.stdin.buffer.read(131073); len(b)<=131072 and hashlib.sha256(b).hexdigest()==sys.argv[1] or sys.exit(1); sys.argv=["approved-stage"]+sys.argv[2:]; exec(compile(b,"<approved-stage>","exec"),{"__name__":"__main__","APPROVED_STAGE":b})' \
  "$stage_sha" --source "$src" --owner "$owner" --stage-sha "$stage_sha" \
  --setup-sha "$setup_sha" --verify-sha "$verify_sha" --common-sha "$common_sha" --client-sha "$client_code_sha")
[[ "$stage" =~ ^/run/agentguard-m5c-review-[a-z0-9_]{8}$ ]]
stage_created=true
provision_started=true
root_run "$stage/m5c_setup.py" "$setup_sha" provision --build "$build" --profile "$PROFILE" \
  --owner "$owner" --server-sha "$server_sha" --client-sha "$client_sha" --mcp-sha "$mcp_sha"
provisioned=true
root_run "$stage/m5c_verify.py" "$verify_sha" --profile "$PROFILE"
