#!/usr/bin/env bash
# Only the helper definitions are loaded. Real collectors are never invoked.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/pm2/pids" "$tmp/pm2/logs" "$tmp/bin"
printf '17\n' > "$tmp/pm2/pids/lab.pid"
printf 'synthetic log\n' > "$tmp/pm2/logs/lab.log"
cat > "$tmp/bin/dpkg" <<'EOF'
#!/usr/bin/env bash
printf 'test dpkg %s\n' "$*"
EOF
cat > "$tmp/bin/journalctl" <<'EOF'
#!/usr/bin/env bash
printf 'sshd: test journal %s\n' "$*"
echo "unrelated"
EOF
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH"
export TEST_PM2="$tmp/pm2"
sed -n '/^_ir_notice() {/,/^_ir_console() {/p' assets/who.sh | sed '$d;s#/root/\.pm2#$TEST_PM2#g' > "$tmp/defs"
source "$tmp/defs"
IR_LOGFILE='' IR_TIMINGS="$tmp/times" IR_PHASE=collect IR_OUTPUT_DIR="$tmp"
IR_DEADLINE=$((SECONDS+40)) IR_OTHER=0 IR_TIMEOUTS=0 IR_SKIPPED=0 IR_TRUNCATED=0 _IR_LOG="$tmp/errors"
IR_SHORT=8 IR_LONG=20 IR_MODE=quick
for task in dpkg_verify journal_auth pm2_processes pm2_logs; do
    _ir_run "$task" 'exit 91' "$tmp/$task"
done
grep -Fq 'test dpkg -V bash coreutils openssh-server' "$tmp/dpkg_verify"
grep -Fq 'test journal --quiet --no-pager -n 3000' "$tmp/journal_auth"
! grep -Fq 'unrelated' "$tmp/journal_auth" || exit 1
grep -Fq 'lab.pid' "$tmp/pm2_processes"
grep -Fq 'synthetic log' "$tmp/pm2_logs"
[[ $(grep -c $'\tlimited\t0' "$IR_TIMINGS") -eq 4 ]]
IR_MODE=normal
_ir_run dpkg_verify 'echo original' "$tmp/normal"
grep -Fxq 'original' "$tmp/normal"
grep -Fq $'\tok\t0' "$IR_TIMINGS"
echo 'PASS quick dpkg, journal, PM2 metadata/log fallback and normal command'
