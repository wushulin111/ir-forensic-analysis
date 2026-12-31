#!/bin/bash
# 本地性能修正 + 证据完整性增强版。即使使用 sh 调用也切换到 Bash。
if [ -z "$BASH_VERSION" ]; then exec /bin/bash "$0" "$@"; fi
IR_SCRIPT=${BASH_SOURCE[0]}
[[ $IR_SCRIPT == /* ]] || IR_SCRIPT="$PWD/$IR_SCRIPT"

# POSIX兼容的模式匹配函数
_match() { case "$1" in $2) return 0 ;; *) return 1 ;; esac; }
# POSIX兼容的 echo -e 替代
echoe() { printf '%b\n' "$*"; }
# ============================================================
# Linux入侵检测报告工具 - Whoamicheck [司稽]
# Author: Enomothem
# Time: 2021年2月8日
# Modified: 2026年5月8日 - 全面重构
#   - IR取证收集：按挥发性排序，/proc深度采集，完整性校验
#   - 修复：临时文件安全、变量作用域、find缺路径、color写入文件
#   - 新增：容器检测、LD_PRELOAD检测、SUID/SGID排查
#   - 重构：fk_userlogin去重复、网卡检测兼容现代命名
#   - v8.0.0: 后门检测(SUID/Cap/SSH软连接/OpenSSH/PAM/命令替换/盖茨木马/隐藏进程)
#   - v8.0.0: 认证增强(sshd_config审计/authorized_keys审计/shadow空密码)
#   - v8.0.0: 服务与启动项补全(anacron/xinetd/inetd/cron全量)
#   - v8.0.0: 日志分析增强(Web日志分析/数据库日志/lastb暴力破解)
#   - v8.0.0: 文件系统增强(系统文件近期修改/tmp+shm可执行文件hash)
#   - v8.0.0: 新增 -d/--backdoor -e/--auth 选项
#   - v8.1.0: IR取证目录结构对齐DIRECTORY_MAPPING.md
#   - v8.1.0: 持久化增强(用户bashrc/profile劫持/用户systemd服务/内核模块持久化/XDG自动启动/包管理器hook劫持)
#   - v8.1.0: 新增勒索病毒检测(16种勒索信文件名搜索/14个勒索扩展名扫描)
#   - v8.1.0: 新增供应链风险检测(第三方远程工具扫描/ESXi容器虚拟化环境检测)
# ============================================================

set -o pipefail 2>/dev/null || true

# --------------------------------------
#        | 全局变量 |
# --------------------------------------

VER="2026.12.30@whoamicheck-version 8.0.1-local.irplus.1"
WHOAMICHECK=${USER:-$UID}

# 默认路径
CONF_PATH="$HOME/.whok"
CONF_FILE="chief-inspector.conf"
OUTPUT="output"
OUTPUT_M="output/html"
OUTPUT_T="output/text"
AUTHLOG_FILE="/var/log/auth.log"
SECURE_FILE="/var/log/secure"
IR_OUTPUT_DIR="/opt/ir_evidence"

# --------------------------------------
#        | 颜色定义 |
# --------------------------------------

readonly _R="\033[0m"
readonly _BOLD="\033[1m"
readonly _RED="\033[1;31m"
readonly _GREEN="\033[32m"
readonly _YELLOW="\033[33m"
readonly _ORANGE="\033[1;93m"
readonly _BLUE="\033[1;34m"
readonly _PURPLE="\033[35m"
readonly _CYAN="\033[36m"
readonly _WHITE="\033[1;37m"
readonly _BG_RED="\033[41m"

# 状态标记
_SUC="[${_GREEN}SUCCESS${_R}]"
_WAR="[${_ORANGE}WARNING${_R}]"
_ERR="[${_RED}ERROR${_R}]"
_OK="[${_GREEN}+${_R}]"
_NO="[${_RED}-${_R}]"
_INFO="[${_BLUE}*${_R}]"

# --------------------------------------
#        | 工具函数 |
# --------------------------------------

# 分隔线
_print_bar() {
    printf "${_RED}%50s${_R}\n" "[ $1 ]"
}

# 本地测试版：仅给 -q 和 -a 启用时限。所有时限均为秒。
_ir_init() {
    case "$1" in
        normal) IR_MODE=normal; IR_SHORT=20; IR_LONG=60; IR_PROC=75; IR_TOTAL=600; IR_PACK=300 ;;
        --quick) IR_MODE=quick; IR_SHORT=8; IR_LONG=20; IR_PROC=25; IR_TOTAL=180; IR_PACK=180 ;;
        *) echo '用法: bash who.sh -q [--quick] 或 bash who.sh -a [--quick]' >&2; return 2 ;;
    esac
    if ! command -v timeout >/dev/null || ! timeout -k 1 3 bash -c 'exit 0' </dev/null >/dev/null 2>&1; then
        echo '未找到可用的 timeout -k。请检查 GNU coreutils 和 Bash，已停止以免无限等待。' >&2
        return 2
    fi
    IR_DEADLINE=$((SECONDS+IR_TOTAL))
    IR_TIMEOUTS=0; IR_SKIPPED=0; IR_EXHAUSTED=0; IR_TRUNCATED=0; IR_OTHER=0; IR_TIMING_ERROR=0
    IR_CAPTURE_FILE=''; IR_LOGFILE=''; IR_TIMINGS=''; IR_PHASE=collect
    export SYSTEMD_PAGER=cat SYSTEMD_COLORS=0
    printf '模式 %s，采集预算 %ss，单项 %s/%ss，进程明细 %ss。归档单独计时。\n' "$IR_MODE" "$IR_TOTAL" "$IR_SHORT" "$IR_LONG" "$IR_PROC" >&2
}

_ir_notice() {
    printf '%s\n' "$*" >&2
    if [[ -n $IR_LOGFILE ]]; then
        printf '%s\n' "$*" >> "$IR_LOGFILE" || IR_TIMING_ERROR=1
    fi
}

_ir_record() {
    if [[ -n $IR_TIMINGS ]]; then
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$IR_PHASE" "$1" "$2" "$3" "$4" "$5" "$6" >> "$IR_TIMINGS" || IR_TIMING_ERROR=1
    fi
}

# 由 timeout 管理整个子命令组，包含管道。父进程保留已写入的文件。
_ir_step() {
    local label=$1 cap=$2 start=$SECONDS rc=0 state=ok duration remain
    shift 2
    remain=$((IR_DEADLINE-start))
    if (( remain <= 0 || cap == 0 )); then
        if (( remain <= 0 )); then state=budget_skipped; IR_EXHAUSTED=1; else state=quick_skipped; fi
        IR_SKIPPED=$((IR_SKIPPED+1))
        _ir_record "$label" "$start" 0 0 "$state" -
        _ir_notice "[$start s] $label  $state"
        return 125
    fi
    (( cap > remain )) && cap=$remain
    _ir_notice "[$start s] 开始 $label，时限 $cap s"
    if [[ -n $IR_CAPTURE_FILE ]]; then
        timeout -k 3 "$cap" "$@" </dev/null >> "$IR_CAPTURE_FILE" 2>> "$_IR_LOG" || rc=$?
    else
        timeout -k 3 "$cap" "$@" </dev/null || rc=$?
    fi
    duration=$((SECONDS-start))
    case "$rc" in
        0) state=ok
           if [[ ${IR_LIMITED_RESULT:-0} == 1 ]]; then state=limited; fi ;;
        124|137) state=timeout_or_killed; IR_TIMEOUTS=$((IR_TIMEOUTS+1)) ;;
        126|127) state=unavailable; IR_OTHER=$((IR_OTHER+1)) ;;
        141) state=pipe_closed; IR_TRUNCATED=$((IR_TRUNCATED+1)) ;;
        *) state=nonzero; IR_OTHER=$((IR_OTHER+1)) ;;
    esac
    _ir_record "$label" "$start" "$duration" "$cap" "$state" "$rc"
    _ir_notice "[$SECONDS s] 结束 $label  $state  用时 $duration s  rc=$rc"
    return "$rc"
}

_ir_run() {
    local desc=$1 cmd=$2 outfile=$3 cap=$IR_SHORT scope='' IR_LIMITED_RESULT=0
    case "$desc" in
        suid|sgid|world_writable|world_writable_dirs|hidden_dirs|recent_modified|ssh_keys|tmp_exec_hash|capabilities|rpm_verify|debsums_check|unhide|encrypted_extensions|ransom_notes|bash_history|lsof|dpkg_verify|systemd_unit_contents|initd_contents|package_hook_contents|docker_inspect|docker_logs_tail|pm2_processes|pm2_logs|copy_system_logs|copy_nginx_logs|copy_pm2_logs|journal_auth)
            cap=$IR_LONG ;;
    esac
    if [[ $IR_MODE == quick ]]; then
        scope='-xdev'
        case "$desc" in
            rpm_verify|debsums_check|unhide|capabilities) cap=0 ;;
            tmp_exec|tmp_exec_hash|recent_system_modified|ransom_notes|encrypted_extensions|bash_history)
                cmd=${cmd/ -type f / -xdev -type f }
                ;;
        esac
    fi
    # 快速模式只核验指定软件包，并从最近 3000 条日志中过滤。正常模式保留完整命令。
    if [[ $IR_MODE == quick ]]; then
        case "$desc" in
            dpkg_verify)
                IR_LIMITED_RESULT=1; cap=8
                cmd='command -v dpkg >/dev/null || exit 127
                    echo "scope: bash coreutils openssh-server sudo systemd cron libpam-modules util-linux"
                    dpkg -V bash coreutils openssh-server sudo systemd cron libpam-modules util-linux' ;;
            journal_auth)
                IR_LIMITED_RESULT=1; cap=8
                cmd='command -v journalctl >/dev/null || exit 127
                    echo "scope: matches in last 3000 journal entries (not 7 days or all boot warnings)"
                    journalctl --quiet --no-pager -n 3000 -o short-iso | awk "/sshd|sudo|systemd-logind|[Ww]arning|[Ee]rror/"' ;;
        esac
    fi
    # PM2 不在采集环境 PATH 时仅核对已有 PID 记录与日志，不启动守护进程或加载用户 shell。
    if [[ $desc == pm2_processes || $desc == pm2_logs ]]; then
        if ! command -v pm2 >/dev/null 2>&1 || [[ ! -S /root/.pm2/rpc.sock ]]; then
            IR_LIMITED_RESULT=1; cap=$IR_SHORT
            if [[ $desc == pm2_processes ]]; then
                cmd='[[ -d /root/.pm2/pids && ! -L /root/.pm2 && ! -L /root/.pm2/pids ]] || exit 127
                    echo "scope: existing PM2 PID records, not proof of running processes"
                    for f in /root/.pm2/pids/*.pid; do
                        [[ -f $f && ! -L $f ]] || continue
                        pid=$(head -c 16 -- "$f") || exit 1
                        [[ $pid =~ ^[0-9]+$ ]] && printf "%s\t%s\n" "${f##*/}" "$pid"
                    done; true'
            else
                cmd='[[ -d /root/.pm2/logs && ! -L /root/.pm2 && ! -L /root/.pm2/logs ]] || exit 127
                    echo "scope: last 2000 lines of local PM2 logs combined"
                    find /root/.pm2/logs -maxdepth 1 -type f -name "*.log" -size -100M -exec tail -n 2000 -v -- {} + | tail -n 2000'
            fi
        fi
    fi
    # 在进入虚拟目录前剪枝。/proc 明细由单独的有时限任务处理。
    case "$desc" in
        ssh_keys|suid|sgid|world_writable|world_writable_dirs|hidden_dirs|recent_modified)
            if [[ $desc != ssh_keys ]]; then cmd=${cmd/ 2>\/dev\/null/ -print 2>\/dev\/null}; fi
            cmd="find / $scope \\( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /snap -o -path /var/lib/docker -o -path /var/lib/containerd -o -path \"\$1\" \\) -prune -o ${cmd#find / }" ;;
    esac
    # 命令文本均为本脚本内的固定采集项，不把证据路径拼入命令。
    local IR_CAPTURE_FILE="$outfile"
    _ir_step "$desc" "$cap" bash -o pipefail -c "$cmd" ir-collect "$IR_OUTPUT_DIR" || :
}

_ir_console() {
    local label=$1 cap=$2; shift 2
    _ir_step "$label" "$cap" "$@" || :
}

_ir_all() {
    _ir_init "$1" || return $?
    local job
    for job in fk_portstatus fk_procserv fk_devicestatus fk_baseinfo fk_history fk_userinfo fk_crontab \
               fk_service_startup_enhanced fk_fileinfo fk_filemove fk_filesystem_enhanced fk_backdoor_check \
               fk_auth_enhanced fk_log_analysis_enhanced fk_wsfinder; do
        _ir_console "$job" "$IR_LONG" bash -c '. "$1" || exit 2; "$2"' ir-stage "$IR_SCRIPT" "$job"
    done
    _ir_notice "巡检结束，超时或被终止 $IR_TIMEOUTS，主动跳过 $IR_SKIPPED，管道主动截断 $IR_TRUNCATED，其他非零 $IR_OTHER"
    if (( IR_TIMEOUTS || IR_SKIPPED )); then return 3; fi
    return 0
}

_ir_proc() {
    local COLLECT_DIR="$1" pid_path n=0
    for pid_path in /proc/[0-9]*; do
        n=$((n+1))
        if (( n % 100 == 0 )); then printf '  /proc 已遍历 %d 个进程目录\n' "$n" >&2; fi
        local p=${pid_path##*/}
        echo "=== PID $p ===" >> "$COLLECT_DIR/1_volatile/proc_exe_links.txt"
        ls -ln /proc/$p/exe 2>/dev/null >> "$COLLECT_DIR/1_volatile/proc_exe_links.txt"
        echo "=== PID $p ===" >> "$COLLECT_DIR/1_volatile/proc_maps.txt"
        cat /proc/$p/maps 2>/dev/null >> "$COLLECT_DIR/1_volatile/proc_maps.txt"
        echo "=== PID $p ===" >> "$COLLECT_DIR/1_volatile/proc_environ.txt"
        tr '\0' '\n' 2>/dev/null < /proc/$p/environ | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' >> "$COLLECT_DIR/1_volatile/proc_environ.txt"
        echo "=== PID $p ===" >> "$COLLECT_DIR/1_volatile/proc_fd.txt"
        ls -ln /proc/$p/fd 2>/dev/null >> "$COLLECT_DIR/1_volatile/proc_fd.txt"
        echo "=== PID $p ===" >> "$COLLECT_DIR/1_volatile/proc_cmdline.txt"
        cat /proc/$p/cmdline 2>/dev/null | tr '\0' ' ' >> "$COLLECT_DIR/1_volatile/proc_cmdline.txt"
        echo >> "$COLLECT_DIR/1_volatile/proc_cmdline.txt"
        echo "=== PID $p ===" >> "$COLLECT_DIR/1_volatile/proc_status.txt"
        grep -E '^(Name|State|Pid|PPid|Uid|Gid|NSpid|CapEff|NoNewPrivs|Seccomp):' /proc/$p/status 2>/dev/null >> "$COLLECT_DIR/1_volatile/proc_status.txt"
        echo "=== PID $p ===" >> "$COLLECT_DIR/1_volatile/proc_cgroup.txt"
        cat /proc/$p/cgroup 2>/dev/null >> "$COLLECT_DIR/1_volatile/proc_cgroup.txt"
        echo "=== PID $p ===" >> "$COLLECT_DIR/1_volatile/proc_cwd_root.txt"
        ls -ln /proc/$p/cwd /proc/$p/root 2>/dev/null >> "$COLLECT_DIR/1_volatile/proc_cwd_root.txt"
    done

    return 0
}

# 检测OS类型
_detect_os() {
    if [ ! -f /etc/os-release ]; then
        OSNAME="Unknown"; OSTYPE="RedHat"; return
    fi
    local pretty=$(grep PRETTY_NAME /etc/os-release | cut -d= -f2 | tr -d '"')
    case "$pretty" in
        *Debian*|*Ubuntu*|*Kali*|*Parrot*|*Deepin*) OSNAME="${pretty%% *}" OSTYPE="Debian" ;;
        *CentOS*|*Red*Hat*|*Fedora*|*Rocky*|*Alma*) OSNAME="${pretty%% *}" OSTYPE="RedHat" ;;
        *) OSNAME="Unknown"; OSTYPE="RedHat" ;;
    esac
}

# 获取认证日志路径
_get_auth_log() {
    if [ -f "$AUTHLOG_FILE" ]; then echo "$AUTHLOG_FILE"
    elif [ -f "$SECURE_FILE" ]; then echo "$SECURE_FILE"
    else echo ""; fi
}

# --------------------------------------
#        | LOGO & HELP |
# --------------------------------------

logo()
{
    local hh="${_R}${_GREEN}<bug>${_R}${_RED}"
    local s="${_R}\e[1;31m777${_R}${_RED}"
    local r="${_R}${_YELLOW}who!${_R}${_RED}"
    local x="${_R}${_ORANGE}root${_R}${_RED}"
    printf "${_RED} ██╗    ██╗██╗  ██╗ ██████╗  █████╗ ███╗   ███╗██╗    ███████╗██╗   ██╗ ██████╗██╗  ██╗ ${_R}\n"
    printf "${_RED} ██║${x}██║██║  ██║██╔═══██╗██╔══██╗████╗ ████║██║    ██╔════╝██║   ██║██╔════╝██║ ██╔╝ ${_R}\n"
    printf "${_RED} ██║ █╗ ██║███████║██║${s}██║███████║██╔████╔██║██║    █████╗  ██║   ██║██║${hh}█████╔╝  ${_R}\n"
    printf "${_RED} ██║███╗██║██╔══██║██║   ██║██╔══██║██║╚██╔╝██║██║    ██╔══╝  ██║   ██║██║     ██╔═██╗  ${_R}\n"
    printf "${_RED} ╚███╔███╔╝██║  ██║╚██████╔╝██║  ██║██║ ╚═╝ ██║██║    ██║     ╚██████╔╝╚██████╗██║  ██╗ ${_R}\n"
    printf "${_RED}  ╚══╝╚══╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝╚═╝    ╚═╝ ${r} ╚═════╝  ╚═════╝╚═╝  ╚═╝ ${_R}\n"
    printf "       Hi ${WHOAMICHECK}          ${VER}          by \\Eonian Sharp\\ -${_BLUE} Enomothem${_R}\n"
}

help_cn()
{
    logo
    local W1=30 W2=55
    printf "%-${W1}s %-${W2}s\n" "使用方法:" ""
    printf "\n"
    printf "\t%-${W1}s %-${W2}s\n" "-v --version"              "版本信息"
    printf "\t%-${W1}s %-${W2}s\n" "-h --help"                 "帮助指南"
    printf "\n"
    printf "  %-${W1}s %-${W2}s\n" "QUICK" ""
    printf "\t%-${W1}s %-${W2}s\n" "-u --user-device"          "查看设备基本信息"
    printf "\t%-${W1}s %-${W2}s\n" "-l --login [FILEPATH]"     "用户登录信息 [default:auto]"
    printf "\t%-${W1}s %-${W2}s\n" "-n --nomal"                "基本输出模式"
    printf "\t%-${W1}s %-${W2}s\n" "-a --all"                  "全量输出模式（按挥发性排序）"
    printf "\n"
    printf "  %-${W1}s %-${W2}s\n" "SPECIAL" ""
    printf "\t%-${W1}s %-${W2}s\n" "-x --proc-serv"            "进程与服务状态"
    printf "\t%-${W1}s %-${W2}s\n" "-p --port"                 "端口开放与HTTP探测"
    printf "\t%-${W1}s %-${W2}s\n" "-s --os-status"            "系统状态信息"
    printf "\n"
    printf "  %-${W1}s %-${W2}s\n" "RISK" ""
    printf "\t%-${W1}s %-${W2}s\n" "-b --baseline"             "基线安全评估（含认证增强）"
    printf "\t%-${W1}s %-${W2}s\n" "-r --risk"                 "内核漏洞检测"
    printf "\t%-${W1}s %-${W2}s\n" "-k --rookitcheck"          "Rootkit/SSH后门检测（含后门检测）"
    printf "\t%-${W1}s %-${W2}s\n" "-d --backdoor"             "后门检测（SUID/Cap/SSH软连接/OpenSSH/PAM/命令替换/盖茨木马）"
    printf "\t%-${W1}s %-${W2}s\n" "-e --auth"                 "认证安全增强（sshd_config/authorized_keys/shadow）"
    printf "\t%-${W1}s %-${W2}s\n" "-w --webshell [PATH]"      "Webshell检测 [default:/var/www;/www/wwwroot]"
    printf "\n"
    printf "  %-${W1}s %-${W2}s\n" "OUTPUT" ""
    printf "\t%-${W1}s %-${W2}s\n" "-q --pack"                 "IR取证收集+打包，含耗时记录、超时保护"
    printf "\t%-${W1}s %-${W2}s\n" "-q --quick"                "快速打包（缩短时限，限制软件包和日志范围，跳过4个重任务）"
    printf "\t%-${W1}s %-${W2}s\n" "-a --quick"                "原有巡检流程，使用较短时限"
    printf "\n"
}

# --------------------------------------
#        | 用户登录分析 |
# --------------------------------------

# 通用登录分析（适配 Debian/RedHat 日志格式）
fk_userlogin()
{
    _print_bar "用户登录分析"

    local AUTH_LOG
    if [ -n "$FILE" ] && [ -f "$FILE" ]; then
        AUTH_LOG="$FILE"
    else
        AUTH_LOG=$(_get_auth_log)
    fi

    if [ -z "$AUTH_LOG" ] || [ ! -f "$AUTH_LOG" ]; then
        printf "$_WAR 未找到认证日志（$AUTHLOG_FILE / $SECURE_FILE）\n"
        return
    fi

    printf "$_INFO 日志文件: $AUTH_LOG\n\n"

    # 登录成功
    echoe "${_BG_RED}\n『 登录成功记录 』${_R}\n"
    grep "Accepted" "$AUTH_LOG" | awk '{print "时间:"$1"-"$2"-"$3"\t"$9"@""$11"\t方式:"$7}' | tail -20

    # 暴力破解统计
    echoe "${_BG_RED}\n『 SSH暴力破解 - 攻击者IP TOP15 』${_R}\n"
    grep "Failed password" "$AUTH_LOG" | grep -oP '\d+\.\d+\.\d+\.\d+' | sort | uniq -c | sort -rn | head -15 | \
        awk '{printf "  [%s] %s次  %s\n", ($1>100?"🔴":"🟡"), $1, $2}'

    # 被枚举的用户名
    echoe "${_BG_RED}\n『 被爆破用户名 TOP10 』${_R}\n"
    grep "Failed password for" "$AUTH_LOG" | grep -v "invalid" | awk '{print $9}' | sort | uniq -c | sort -rn | head -10 | \
        awk '{printf "  [+] 用户: %-15s 尝试: %s次\n", $2, $1}'

    # 不存在的用户名枚举
    echoe "${_BG_RED}\n『 枚举不存在的用户名 』${_R}\n"
    grep "Failed password for invalid user" "$AUTH_LOG" | awk '{print $11 " --> " $13}' | sort | uniq -c | sort -rn | head -10 | \
        awk '{printf "  [+] IP:%-18s 尝试用户: %s\n", $2, $3}'

    echo
}

# --------------------------------------
#        | 基本信息 |
# --------------------------------------

fk_baseinfo()
{
    _print_bar "基本信息"

    # 网卡检测（兼容现代命名：eth/enp/ens/br/docker）
    local IP="" ZW="" GW=""
    IP=$(hostname -I 2>/dev/null | awk '{print $1}')
    GW=$(ip route 2>/dev/null | grep default | awk '{print $3}' | head -1)
    local HN=$(hostname)
    local VM=$(lscpu 2>/dev/null | grep -E "Hyper.*:|Virtu|超管理器" | awk -F[:：] '{print $2}' | sed 's/ //g' | paste -sd, | sed 's/,full//g')
    local DNS=$(grep nameserver /etc/resolv.conf 2>/dev/null | awk '{print $2}' | paste -sd,)
    local OS=$(uname -r)
    _detect_os
    local OSNAME_VER=$(grep '^VERSION_ID=' /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"')
    local TUN=$(uptime -p 2>/dev/null || uptime | sed 's/user.*$//' | awk '{print $NF}')
    local M_TIME=$(date +"%Y-%m-%d %H:%M:%S")

    local LAST=$(last -i 2>/dev/null | head -15)
    local LASTLOG=$(lastlog 2>/dev/null | grep -v Never)
    local ONLINE=$(who 2>/dev/null)

    printf "  %-18s ${_CYAN}%s${_R}\n" "IP地址" "$IP"
    printf "  %-18s %s\n" "网关" "${GW:-unknown}"
    printf "  %-18s ${_YELLOW}%s${_R}「 ${_RED}%s${_R} 」\n" "主机名/用户" "$HN" "$WHOAMICHECK"
    printf "  %-18s %s\n" "DNS" "${DNS:-unknown}"
    printf "  %-18s %s\n" "内核" "$OS"
    printf "  %-18s ${_BG_YELLOW}%s %s${_R}「 ${_BLUE}%s${_R} 」\n" "系统" "$OSNAME" "$OSNAME_VER" "${VM:-物理机}"
    printf "  %-18s ${_PURPLE}%s${_R}\n" "运行时间" "$TUN"
    printf "  %-18s ${_GREEN}%s${_R}\n" "采集时间" "$M_TIME"

    echo "------------------------------------------------------"
    echoe "${_RED}> 在线用户${_R}"
    printf "%s\n" "$ONLINE"
    echo "------------------------------------------------------"
    echoe "${_RED}> 最近登录${_R}"
    printf "%s\n" "$LAST"
    echo "------------------------------------------------------"
    echoe "${_RED}> 最后登录${_R}"
    printf "%s\n" "$LASTLOG"
    echo "------------------------------------------------------"
}

# --------------------------------------
#        | 系统状态 |
# --------------------------------------

fk_devicestatus()
{
    _print_bar "系统状态"

    local MEM=$(free -m 2>/dev/null | awk 'NR==2{printf "%.1f%% (已用%dm/总量%dm)", $3*100/$2, $3, $2}')
    local DISK=$(df -h / 2>/dev/null | awk '$NF=="/"{printf "%s (已用/总量)", $5}')
    local LOAD=$(cat /proc/loadavg 2>/dev/null | awk '{printf "%s %s %s (1/5/15min)", $1, $2, $3}')
    local CPU_N=$(nproc 2>/dev/null || echo "?")

    printf "  %-12s %s\n" "内存" "$MEM"
    printf "  %-12s %s\n" "磁盘/" "$DISK"
    printf "  %-12s %s (CPU核心: %s)\n" "负载" "$LOAD" "$CPU_N"
    echo
}

# --------------------------------------
#        | 进程与服务 |
# --------------------------------------

fk_procserv()
{
    _print_bar "进程与服务"

    echoe "${_RED}> 进程列表 (CPU TOP20)${_R}"
    ps aux --sort=-%cpu 2>/dev/null | head -21
    echo

    echoe "${_RED}> 运行中的服务${_R}"
    systemctl list-units --type=service --state=running 2>/dev/null | head -30
    echo

    # 检查已删除二进制的进程
    echoe "${_RED}> 已删除二进制的进程（可能残留或恶意）${_R}"
    local deleted=0
    for pid in /proc/[0-9]*; do
        local p=$(basename $pid)
        local exe_link=$(readlink /proc/$p/exe 2>/dev/null)
        if _match "$exe_link" '*deleted*'; then
            local cmd=$(cat /proc/$p/cmdline 2>/dev/null | tr '\0' ' ')
            printf "  ${_ORANGE}[!] PID:%-8s EXE:%s${_R}\n" "$p" "$exe_link"
            printf "      CMD: %s\n" "$cmd"
            deleted=$((deleted+1))
        fi
    done
    if [ $deleted -eq 0 ]; then
        printf "  ${_GREEN}[+] 未发现已删除二进制的进程${_R}\n"
    fi
    echo
}

# --------------------------------------
#        | 端口信息 |
# --------------------------------------

fk_portstatus()
{
    _print_bar "端口信息"

    echoe "${_RED}> 监听端口${_R}"
    ss -tulpn 2>/dev/null | grep LISTEN || netstat -tlnp 2>/dev/null | grep LISTEN
    echo

    echoe "${_RED}> 已建立的外部连接${_R}"
    ss -tnp 2>/dev/null | grep ESTAB | grep -v '127.0.0' | head -20
    echo
}

# --------------------------------------
#        | 历史命令 |
# --------------------------------------

fk_history()
{
    _print_bar "历史命令"

    echoe "${_RED}> 当前用户最近命令${_R}"
    cat ~/.*sh_history 2>/dev/null | tail -20
    echo

    echoe "${_RED}> 所有用户历史文件${_R}"
    find /home /root -name '.*sh_history' -exec echo "=== {} ===" \; -exec tail -5 {} \; 2>/dev/null
    echo
}

# --------------------------------------
#        | 计划任务 |
# --------------------------------------

fk_crontab()
{
    _print_bar "计划任务"

    echoe "${_RED}> 当前用户 crontab${_R}"
    crontab -l 2>/dev/null || echo "  (无)"
    echo

    echoe "${_RED}> /etc/crontab${_R}"
    grep -vE '^\s*#|^\s*$' /etc/crontab 2>/dev/null || echo "  (空)"
    echo

    echoe "${_RED}> /etc/cron.d/${_R}"
    ls -la /etc/cron.d/ 2>/dev/null
    for f in /etc/cron.d/*; do
        [ -f "$f" ] && echo "--- $f ---" && grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null
    done
    echo

    echoe "${_RED}> /var/spool/cron/${_R}"
    ls -laR /var/spool/cron/ 2>/dev/null
    for f in /var/spool/cron/crontabs/*; do
        [ -f "$f" ] && echo "--- $f ---" && grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null
    done
    echo

    echoe "${_RED}> systemd timers${_R}"
    systemctl list-timers --all 2>/dev/null | head -20
    echo
}

# --------------------------------------
#        | 文件排查 |
# --------------------------------------

fk_fileinfo()
{
    _print_bar "文件排查"

    for dir in /home /opt /tmp /var/tmp /dev/shm; do
        if [ -d "$dir" ]; then
            echoe "${_RED}> $dir 目录内容${_R}"
            ls -la "$dir" 2>/dev/null | head -15
            echo
        fi
    done
}

fk_filemove()
{
    _print_bar "文件修改排查"

    echoe "${_RED}> 最近3天修改的文件（排除/proc /sys /dev）${_R}"
    find / -type f -mtime -3 2>/dev/null | grep -vE '/proc|/sys|/dev|/run' | head -100
    echo

    echoe "${_RED}> /tmp /var/tmp /dev/shm 可执行文件${_R}"
    find /tmp /var/tmp /dev/shm -type f -executable 2>/dev/null || echo "  (无)"
    echo

    echoe "${_RED}> SSH PublicKey 状态${_R}"
    find / -name authorized_keys -exec stat -c '%n 修改:%y 权限:%a' {} \; 2>/dev/null | grep -v '/proc'
    echo
}

# --------------------------------------
#        | 用户信息 |
# --------------------------------------

fk_userinfo()
{
    _print_bar "用户信息排查"

    echoe "${_RED}> UID=0 的用户（root权限）${_R}"
    awk -F: '$3==0{print $1}' /etc/passwd
    echo

    echoe "${_RED}> /etc/passwd 最近10个用户${_R}"
    tail -10 /etc/passwd
    echo

    echoe "${_RED}> 有登录Shell的用户${_R}"
    grep -vE 'nologin|false|sync|halt|shutdown' /etc/passwd | cut -d: -f1,7
    echo

    echoe "${_RED}> sudo权限用户${_R}"
    grep -vE '^#|^$' /etc/sudoers 2>/dev/null | grep "ALL=(ALL)" || echo "  (无法读取)"
    echo

    echoe "${_RED}> SSH授权密钥${_R}"
    find / -name authorized_keys -exec echo "=== {} ===" \; -exec cat {} \; 2>/dev/null | grep -v '/proc'
    echo

    fk_userlogin
}

# --------------------------------------
#        | Rootkit/SSH后门检测 |
# --------------------------------------

fk_sshlink()
{
    _print_bar "Rootkit & SSH后门检测"

    # 1. 非标准端口的sshd
    echoe "${_RED}> 非标准端口 sshd 进程${_R}"
    local found=0
    for pid in /proc/[0-9]*; do
        local p=$(basename $pid)
        local exe=$(readlink /proc/$p/exe 2>/dev/null)
        if _match "$exe" '*/sshd'; then
            local cmdline=$(cat /proc/$p/cmdline 2>/dev/null | tr '\0' ' ')
            if ! _match "$cmdline" '*:22 *' && ! _match "$cmdline" '* -p 22*'; then
                printf "  ${_ORANGE}[!] PID:%-8s EXE:%s CMD:%s${_R}\n" "$p" "$exe" "$cmdline"
                found=$((found+1))
            fi
        fi
    done
    [ $found -eq 0 ] && printf "  ${_GREEN}[+] 未发现非标准端口sshd${_R}\n"
    echo

    # 2. LD_PRELOAD 检查
    echoe "${_RED}> /etc/ld.so.preload${_R}"
    if [ -f /etc/ld.so.preload ] && [ -s /etc/ld.so.preload ]; then
        printf "  ${_ORANGE}[!] 文件存在且非空！内容:${_R}\n"
        cat /etc/ld.so.preload
    else
        printf "  ${_GREEN}[+] 不存在或为空${_R}\n"
    fi
    echo

    # 3. 可疑内核模块
    echoe "${_RED}> 最近加载的内核模块${_R}"
    lsmod 2>/dev/null | tail -10
    echo

    # 4. 异常 /proc/pid/exe（deleted/替换）
    echoe "${_RED}> 已删除或异常的可执行进程${_R}"
    fk_procserv | grep -A2 "已删除"
    echo
}

# --------------------------------------
#        | Webshell检测 |
# --------------------------------------

fk_wsfinder()
{
    _print_bar "Webshell检测"

    # 白名单：常见框架目录，跳过以减少误报
    local WS_EXCLUDE="-path */vendor/* -o -path */node_modules/* -o -path */cache/* -o -path */session/*"

    local WEBSHELL_RULE_PHP='array_map\(|pcntl_exec\(|proc_open\(|popen\(|assert\(|phpspy|c99sh|milw0rm|eval?\(|\(gunerpress|\(base64_decoolcode|spider_bc|shell_exec\(|passthru\(|base64_decode\s?\(|gzuncompress\s?\(|gzinflate|\(\$\$\w+|call_user_func\(|call_user_func_array\(|preg_replace_callback\(|preg_replace\(|register_shutdown_function\(|register_tick_function\(|mb_ereg_replace_callback\(|filter_var\(|ob_start\(|usort\(|uksort\(|uasort\(|GzinFlate\s?\(|\$\w+\(\d+\)\.\$\w+\(\d+\)\.|\$\w+=str_replace\(|eval\/\*.*\*\/\('
    local WEBSHELL_RULE_PHP_HIGH='\\b(assert|eval|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\\b[\\/*\\s]*\\(+[\\/*\\s]*((\\$_(GET|POST|REQUEST|COOKIE)\\[.{0,25})|(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13)[\\s\\(]*(\\$_(GET|POST|REQUEST|COOKIE)\\[.{0,25}))'
    local WEBSHELL_RULE_JSP='<%@\spage\simport=[\s\S]*\\u00\d+\\u00\d+|<%@\spage\simport=[\s\S]*Runtime.getRuntime\(\).exec\(request.getParameter\(|Runtime.getRuntime\('

    local search_paths=""
    if [ -n "$WEBSHELL_PATH" ]; then
        search_paths="$WEBSHELL_PATH"
    else
        [ -d "/var/www" ] && search_paths="$search_paths /var/www"
        [ -d "/www/wwwroot" ] && search_paths="$search_paths /www/wwwroot"
    fi

    for wpath in $search_paths; do
        echoe "${_RED}> 扫描 $wpath${_R}"

        # PHP - 高置信度规则
        echo "  [高置信度] PHP危险函数+用户输入"
        find "$wpath" -type f -name "*.php" \( $WS_EXCLUDE \) -prune -o -type f -name "*.php" -exec grep -P -l --color=never "$WEBSHELL_RULE_PHP_HIGH" {} + 2>/dev/null | while read f; do
            printf "    ${_ORANGE}[!] %s${_R}\n" "$f"
        done

        # PHP - 通用规则
        echo "  [通用规则] PHP可疑函数"
        find "$wpath" -type f -name "*.php" \( $WS_EXCLUDE \) -prune -o -type f -name "*.php" -exec grep -P -l --color=never "$WEBSHELL_RULE_PHP" {} + 2>/dev/null | while read f; do
            printf "    ${_YELLOW}[?] %s${_R}\n" "$f"
        done

        # JSP
        echo "  JSP检测"
        find "$wpath" -type f -name "*.jsp" -exec grep -P -l --color=never "$WEBSHELL_RULE_JSP" {} + 2>/dev/null | while read f; do
            printf "    ${_RED}[!] %s${_R}\n" "$f"
        done
        echo
    done
}

# --------------------------------------
#        | 内核漏洞检测 |
# --------------------------------------

dirty_cow()
{
    _print_bar "内核漏洞检测"

    local KERNEL_VER=$(uname -r)
    local MAJOR=$(echo "$KERNEL_VER" | cut -d. -f1)
    local MINOR=$(echo "$KERNEL_VER" | cut -d. -f2)

    printf "$_INFO 当前内核: %s\n\n" "$KERNEL_VER"

    # Dirty COW
    if [ "$MAJOR" -ge 5 ]; then
        printf "  ${_GREEN}[+] Dirty COW (CVE-2016-5195): 不受影响 (5.x+已修复)${_R}\n"
    elif [ "$MAJOR" -eq 4 ] && [ "$MINOR" -ge 8 ]; then
        printf "  ${_GREEN}[+] Dirty COW (CVE-2016-5195): 不受影响 (4.8+已修复)${_R}\n"
    elif [ "$MAJOR" -eq 4 ]; then
        printf "  ${_ORANGE}[!] Dirty COW (CVE-2016-5195): 可能受影响，请确认补丁${_R}\n"
    else
        printf "  ${_RED}[!] Dirty COW (CVE-2016-5195): 可能受影响 (3.x及更早)${_R}\n"
    fi

    # 通用内核漏洞快速评估
    printf "\n  $_INFO 通用评估:\n"
    if [ "$MAJOR" -ge 6 ]; then
        printf "  ${_GREEN}[+] 6.x 内核，版本较新，已知高危内核漏洞大多已修复${_R}\n"
    elif [ "$MAJOR" -eq 5 ]; then
        printf "  ${_GREEN}[+] 5.x 内核，较新，常见漏洞已修复${_R}\n"
    else
        printf "  ${_ORANGE}[!] 内核版本较旧，建议升级或使用专业扫描工具检测${_R}\n"
    fi

    printf "\n  $_INFO 建议: 使用 linux-exploit-suggester 等专业工具进行完整检测\n"
}

# --------------------------------------
#        | 后门检测（手册第3章 Linux权限维持）|
# --------------------------------------

# SUID/SGID 文件扫描
_func_suid_sgid_scan() {
    echoe "${_RED}> SUID 文件 (潜在SUID Shell后门)${_R}"
    find / -perm -4000 -type f 2>/dev/null | while read f; do
        local sz=$(ls -l "$f" 2>/dev/null | awk '{print $5}')
        local mt=$(stat -c '%y' "$f" 2>/dev/null | cut -d. -f1)
        # 标记常见可疑SUID shell
        case "$f" in
            /tmp/*|/dev/shm/*|/var/tmp/*|/home/*)
                printf "  ${_ORANGE}[!] %-60s 大小:%-10s 修改:%s${_R}\n" "$f" "$sz" "$mt"
                ;;
            /bin/bash|/bin/sh|/bin/dash|/bin/zsh|/usr/bin/bash|/usr/bin/sh|/usr/bin/dash|/usr/bin/zsh)
                printf "  ${_YELLOW}[?] %-60s 大小:%-10s 修改:%s${_R}\n" "$f" "$sz" "$mt"
                ;;
            *)
                printf "  ${_GREEN}[+] %-60s 大小:%-10s 修改:%s${_R}\n" "$f" "$sz" "$mt"
                ;;
        esac
    done
    echo

    echoe "${_RED}> SGID 文件${_R}"
    find / -perm -2000 -type f 2>/dev/null | head -50
    echo
}

# Capabilities 后门检测
_func_capabilities_scan() {
    echoe "${_RED}> 文件 Capabilities (提权能力)${_R}"
    if command -v getcap >/dev/null 2>&1; then
        getcap -r / 2>/dev/null | while read line; do
            case "$line" in
                *cap_setuid*|*cap_setgid*|*cap_sys_admin*|*cap_dac_override*|*cap_dac_read_search*)
                    printf "  ${_ORANGE}[!] %s${_R}\n" "$line"
                    ;;
                *)
                    printf "  ${_GREEN}[+] %s${_R}\n" "$line"
                    ;;
            esac
        done
    else
        printf "  ${_WAR} getcap 命令不可用，跳过 Capabilities 检测${_R}\n"
    fi
    echo
}

# SSH软连接后门检测
_func_ssh_softlink_backdoor() {
    echoe "${_RED}> SSH软连接后门检测${_R}"
    local found=0
    # 检查是否有sshd被软链接到可疑路径
    for pid in /proc/[0-9]*; do
        local p=$(basename $pid)
        local exe=$(readlink /proc/$p/exe 2>/dev/null)
        local cmdline=$(cat /proc/$p/cmdline 2>/dev/null | tr '\0' ' ')
        if _match "$exe" '*/sshd' || _match "$cmdline" '*sshd*'; then
            # 检查是否监听在非标准端口且使用PAM软连接
            if _match "$cmdline" '*/tmp/*' || _match "$cmdline" '*/dev/shm/*'; then
                printf "  ${_RED}[!] PID:%-8s 可疑软链接sshd: CMD:%s${_R}\n" "$p" "$cmdline"
                found=$((found+1))
            fi
        fi
    done
    # 检查可疑软链接文件
    for suspicious in /tmp/su /tmp/chsh /tmp/chfn /dev/shm/su; do
        if [ -L "$suspicious" ]; then
            local target=$(readlink "$suspicious")
            if _match "$target" '*sshd*'; then
                printf "  ${_RED}[!] 发现SSH软连接后门: %s -> %s${_R}\n" "$suspicious" "$target"
                found=$((found+1))
            fi
        fi
    done
    # 检查PAM配置是否可被利用
    for pam_file in /etc/pam.d/su /etc/pam.d/chsh /etc/pam.d/chfn; do
        if [ -f "$pam_file" ]; then
            if grep -q 'pam_rootok' "$pam_file" 2>/dev/null; then
                printf "  ${_YELLOW}[?] %s 包含 pam_rootok（可被软连接利用）${_R}\n" "$pam_file"
            fi
        fi
    done
    [ $found -eq 0 ] && printf "  ${_GREEN}[+] 未发现SSH软连接后门${_R}\n"
    echo
}

# OpenSSH后门检测
_func_openssh_backdoor() {
    echoe "${_RED}> OpenSSH后门检测${_R}"
    local sshd_bin=$(which sshd 2>/dev/null || echo "/usr/sbin/sshd")
    local found=0

    # 1. 检查sshd二进制修改时间和大小
    if [ -f "$sshd_bin" ]; then
        local sshd_stat=$(stat -c '%s %y' "$sshd_bin" 2>/dev/null)
        printf "  sshd 二进制: %s\n" "$sshd_bin"
        printf "  大小/修改时间: %s\n" "$sshd_stat"

        # 使用包管理器验证
        if command -v rpm >/dev/null 2>&1; then
            local rpm_check=$(rpm -Vf "$sshd_bin" 2>/dev/null)
            if [ -n "$rpm_check" ]; then
                printf "  ${_ORANGE}[!] RPM校验不一致:${_R}\n"
                echo "  $rpm_check"
                found=$((found+1))
            else
                printf "  ${_GREEN}[+] RPM校验通过${_R}\n"
            fi
        elif command -v dpkg >/dev/null 2>&1; then
            local dpkg_check=$(dpkg -V openssh-server 2>/dev/null)
            if [ -n "$dpkg_check" ]; then
                printf "  ${_ORANGE}[!] DPKG校验不一致:${_R}\n"
                echo "  $dpkg_check"
                found=$((found+1))
            else
                printf "  ${_GREEN}[+] DPKG校验通过${_R}\n"
            fi
        fi
    fi

    # 2. 检查includes.h中的后门特征
    echoe "  ${_RED}> 检查OpenSSH后门特征文件${_R}"
    for inc_dir in /usr/include/ /usr/local/include/; do
        if [ -f "${inc_dir}includes.h" ]; then
            if grep -q 'ILOG\|OLOG\|SECRETPW' "${inc_dir}includes.h" 2>/dev/null; then
                printf "  ${_RED}[!] 发现OpenSSH后门特征: %s${_R}\n" "${inc_dir}includes.h"
                grep -E 'ILOG|OLOG|SECRETPW' "${inc_dir}includes.h" 2>/dev/null | sed 's/^/    /'
                found=$((found+1))
            fi
        fi
    done

    # 3. 检查密码记录文件
    for logfile in /tmp/1.txt /tmp/2.txt; do
        if [ -f "$logfile" ]; then
            printf "  ${_RED}[!] 发现SSH密码记录文件: %s${_R}\n" "$logfile"
            found=$((found+1))
        fi
    done

    [ $found -eq 0 ] && printf "  ${_GREEN}[+] 未发现OpenSSH后门特征${_R}\n"
    echo
}

# PAM后门检测
_func_pam_backdoor() {
    echoe "${_RED}> PAM后门检测${_R}"
    local found=0

    # 1. 检查pam_unix.so修改时间
    for pam_so in /lib/security/pam_unix.so /lib64/security/pam_unix.so; do
        if [ -f "$pam_so" ]; then
            local pam_stat=$(stat -c '%s %y' "$pam_so" 2>/dev/null)
            printf "  %s\n" "$pam_so"
            printf "  大小/修改时间: %s\n" "$pam_stat"

            # 包管理器验证
            if command -v rpm >/dev/null 2>&1; then
                local rpm_check=$(rpm -V pam 2>/dev/null)
                if [ -n "$rpm_check" ]; then
                    printf "  ${_ORANGE}[!] PAM RPM校验不一致:${_R}\n"
                    echo "  $rpm_check"
                    found=$((found+1))
                fi
            elif command -v dpkg >/dev/null 2>&1; then
                local dpkg_check=$(dpkg -V libpam-modules 2>/dev/null)
                if [ -n "$dpkg_check" ]; then
                    printf "  ${_ORANGE}[!] PAM DPKG校验不一致:${_R}\n"
                    echo "  $dpkg_check"
                    found=$((found+1))
                fi
            fi
        fi
    done

    # 2. 检查/etc/pam.d/ 下配置文件修改时间
    echoe "  ${_RED}> /etc/pam.d/ 配置文件修改时间${_R}"
    for f in /etc/pam.d/*; do
        [ -f "$f" ] || continue
        local mtime=$(stat -c '%Y %y' "$f" 2>/dev/null)
        local ts=$(echo "$mtime" | awk '{print $1}')
        # 检查最近30天内修改的pam配置
        local now=$(date +%s)
        local diff=$(( (now - ts) / 86400 ))
        if [ "$diff" -lt 30 ]; then
            printf "  ${_YELLOW}[?] 最近修改(%dd): %s  修改时间: %s${_R}\n" "$diff" "$f" "$(echo $mtime | awk '{print $2}')"
        fi
    done

    [ $found -eq 0 ] && printf "  ${_GREEN}[+] 未发现PAM后门特征${_R}\n"
    echo
}

# 命令替换检测（盖茨木马/RPM校验）
_func_cmd_replace_check() {
    echoe "${_RED}> 关键系统命令完整性检查${_R}"
    local found=0

    # 检查关键命令大小是否异常
    for cmd in ps netstat ls ss lsof find; do
        local cmd_path=$(which $cmd 2>/dev/null)
        [ -z "$cmd_path" ] && continue
        local cmd_size=$(ls -l "$cmd_path" 2>/dev/null | awk '{print $5}')
        printf "  %-8s -> %-30s 大小: %s\n" "$cmd" "$cmd_path" "$cmd_size"
    done
    echo

    # RPM check
    echoe "  ${_RED}> RPM/DPKG 全量校验${_R}"
    if command -v rpm >/dev/null 2>&1; then
        local rpm_va=$(rpm -Va 2>/dev/null | grep -E '^..5' | head -30)
        if [ -n "$rpm_va" ]; then
            printf "  ${_ORANGE}[!] 以下包文件被修改 (5=MD5变化):${_R}\n"
            echo "$rpm_va" | sed 's/^/    /'
            found=$((found+1))
        else
            printf "  ${_GREEN}[+] RPM校验通过${_R}\n"
        fi
    elif command -v debsums >/dev/null 2>&1; then
        local deb_check=$(debsums -c 2>/dev/null | head -30)
        if [ -n "$deb_check" ]; then
            printf "  ${_ORANGE}[!] 以下包文件被修改:${_R}\n"
            echo "$deb_check" | sed 's/^/    /'
            found=$((found+1))
        else
            printf "  ${_GREEN}[+] debsums校验通过${_R}\n"
        fi
    else
        printf "  ${_WAR} 无可用包管理器校验工具${_R}\n"
    fi
    echo

    # 盖茨木马特征检测
    echoe "  ${_RED}> 盖茨木马特征检测${_R}"
    local gates_found=0
    # 检查可疑启动项
    for rc_dir in /etc/rc.d/rc1.d /etc/rc.d/rc2.d /etc/rc.d/rc3.d /etc/rc.d/rc4.d /etc/rc.d/rc5.d; do
        for f in S97DbSecurity* S99selinux; do
            if ls "$rc_dir/$f" 2>/dev/null >/dev/null; then
                printf "  ${_RED}[!] 发现盖茨木马启动项: %s/%s${_R}\n" "$rc_dir" "$f"
                gates_found=$((gates_found+1))
            fi
        done
    done
    # 检查可疑目录
    for gdir in /usr/bin/bsd-port /usr/bin/dpkgd; do
        if [ -d "$gdir" ]; then
            printf "  ${_RED}[!] 发现盖茨木马目录: %s${_R}\n" "$gdir"
            ls -la "$gdir" 2>/dev/null | sed 's/^/    /'
            gates_found=$((gates_found+1))
        fi
    done
    # 检查可疑init脚本
    for gfile in /etc/rc.d/init.d/DbSecuritySpt /etc/rc.d/init.d/selinux; do
        if [ -f "$gfile" ]; then
            printf "  ${_RED}[!] 发现盖茨木马init脚本: %s${_R}\n" "$gfile"
            gates_found=$((gates_found+1))
        fi
    done
    # 检查隐藏sshd
    if [ -f /usr/bin/.sshd ]; then
        printf "  ${_RED}[!] 发现盖茨木马后门: /usr/bin/.sshd${_R}\n"
        gates_found=$((gates_found+1))
    fi
    [ $gates_found -eq 0 ] && printf "  ${_GREEN}[+] 未发现盖茨木马特征${_R}\n"
    echo

    [ $found -eq 0 ] && [ $gates_found -eq 0 ] && printf "  ${_GREEN}[+] 关键命令完整性检查通过${_R}\n"
}

# libprocesshider / 隐藏进程检测
_func_hidden_process_check() {
    echoe "${_RED}> 隐藏进程检测 (libprocesshider/unhide)${_R}"

    # 已有ld.so.preload检测，增强：检查常见隐藏库
    if [ -f /etc/ld.so.preload ] && [ -s /etc/ld.so.preload ]; then
        echoe "  ${_ORANGE}[!] /etc/ld.so.preload 非空，内容:${_R}"
        cat /etc/ld.so.preload | sed 's/^/    /'
        # 检查是否包含libprocesshider
        grep -qi 'processhider\|libprocesshider' /etc/ld.so.preload 2>/dev/null && \
            printf "  ${_RED}[!] 检测到 libprocesshider 特征！${_R}\n"
    fi

    # 使用unhide检测隐藏进程
    if command -v unhide >/dev/null 2>&1; then
        echoe "  ${_CYAN}[*] 使用 unhide 检测隐藏进程...${_R}"
        unhide proc 2>/dev/null | head -30
        echoe "  ${_CYAN}[*] 使用 unhide 检测隐藏端口...${_R}"
        unhide tcp 2>/dev/null | head -20
    else
        printf "  ${_WAR} unhide 未安装，建议安装: apt install unhide / yum install unhide${_R}\n"
    fi
    echo
}

# 完整后门检测函数（交互式显示用）
fk_backdoor_check()
{
    _print_bar "后门检测（手册第3章）"
    _func_suid_sgid_scan
    _func_capabilities_scan
    _func_ssh_softlink_backdoor
    _func_openssh_backdoor
    _func_pam_backdoor
    _func_cmd_replace_check
    _func_hidden_process_check
}

# --------------------------------------
#        | 认证增强 |
# --------------------------------------

# sshd_config 安全审计
_func_sshd_config_audit() {
    echoe "${_RED}> sshd_config 安全审计${_R}"
    local sshd_conf="/etc/ssh/sshd_config"
    if [ ! -f "$sshd_conf" ]; then
        printf "  ${_WAR} $sshd_conf 不存在${_R}\n"
        return
    fi

    local keys="PermitRootLogin PasswordAuthentication PubkeyAuthentication UsePAM Port AllowUsers DenyUsers PermitEmptyPasswords MaxAuthTries"
    for key in $keys; do
        local val=$(grep -E "^\s*${key}" "$sshd_conf" 2>/dev/null | head -1 | awk '{print $2}')
        if [ -z "$val" ]; then
            val="(未配置/默认)"
        fi
        # 安全建议
        case "$key" in
            PermitRootLogin)
                [ "$val" = "yes" ] && val="${val} ${_ORANGE}[!风险]${_R}"
                [ "$val" = "no" ] || [ "$val" = "prohibit-password" ] && val="${val} ${_GREEN}[安全]${_R}"
                ;;
            PasswordAuthentication)
                [ "$val" = "yes" ] && val="${val} ${_ORANGE}[!风险]${_R}"
                [ "$val" = "no" ] && val="${val} ${_GREEN}[安全]${_R}"
                ;;
            PermitEmptyPasswords)
                [ "$val" = "yes" ] && val="${val} ${_RED}[!!高危]${_R}"
                ;;
        esac
        printf "  %-26s %b\n" "$key" "$val"
    done
    echo
}

# authorized_keys 审计
_func_authorized_keys_audit() {
    echoe "${_RED}> authorized_keys 审计${_R}"
    find / -name authorized_keys -exec sh -c '
        f="$1"
        printf "  === %s ===\n" "$f"
        stat -c "  修改时间: %y  权限: %a  所有者: %U:%G" "$f" 2>/dev/null
        echo "  内容行数: $(wc -l < "$f" 2>/dev/null)"
        head -5 "$f" 2>/dev/null | sed "s/^/    /"
    ' _ {} \; 2>/dev/null | grep -v '/proc'
    echo
}

# Shadow文件完整性
_func_shadow_integrity() {
    echoe "${_RED}> Shadow文件完整性 - 空密码/弱密码账号${_R}"
    if [ -f /etc/shadow ] && [ -r /etc/shadow ]; then
        local empty=$(awk -F: '$2==""' /etc/shadow 2>/dev/null)
        local locked=$(awk -F: '$2=="!"||$2=="*"||$2=="!!"' /etc/shadow 2>/dev/null)
        if [ -n "$empty" ]; then
            printf "  ${_RED}[!!] 空密码账号（极度危险）:${_R}\n"
            echo "$empty" | awk -F: '{printf "    %-20s %s\n", $1, $2}' | sed 's/^/    /'
        else
            printf "  ${_GREEN}[+] 无空密码账号${_R}\n"
        fi
        if [ -n "$locked" ]; then
            local locked_count=$(echo "$locked" | wc -l)
            printf "  ${_YELLOW}[?] 锁定/禁用账号: %d个${_R}\n" "$locked_count"
        fi
    else
        printf "  ${_WAR} 无法读取 /etc/shadow（需要root权限）${_R}\n"
    fi
    echo
}

# 认证增强（交互式显示用）
fk_auth_enhanced()
{
    _print_bar "认证安全增强"
    _func_sshd_config_audit
    _func_authorized_keys_audit
    _func_shadow_integrity
}

# --------------------------------------
#        | 服务与启动项补全 |
# --------------------------------------

_func_anacron_check() {
    echoe "${_RED}> anacron 任务${_R}"
    if [ -f /etc/anacrontab ]; then
        grep -vE '^\s*#|^\s*$' /etc/anacrontab 2>/dev/null
    else
        echo "  /etc/anacrontab 不存在"
    fi
    echoe "  ${_RED}> /var/spool/anacron/${_R}"
    ls -la /var/spool/anacron/ 2>/dev/null || echo "  (不存在)"
    for f in /var/spool/anacron/*; do
        [ -f "$f" ] && echo "--- $f ---" && cat "$f" 2>/dev/null
    done
    echo
}

_func_xinetd_inetd_check() {
    echoe "${_RED}> xinetd 服务${_R}"
    if [ -d /etc/xinetd.d ]; then
        ls -la /etc/xinetd.d/ 2>/dev/null
        for f in /etc/xinetd.d/*; do
            [ -f "$f" ] && echo "--- $f ---" && grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null
        done
    else
        echo "  /etc/xinetd.d/ 不存在"
    fi
    echoe "  ${_RED}> inetd 服务${_R}"
    if [ -f /etc/inetd.conf ]; then
        grep -vE '^\s*#|^\s*$' /etc/inetd.conf 2>/dev/null
    else
        echo "  /etc/inetd.conf 不存在"
    fi
    echo
}

_func_cron_full_check() {
    echoe "${_RED}> /var/spool/cron/ 全部用户crontab${_R}"
    for f in /var/spool/cron/*; do
        [ -f "$f" ] && echo "--- $f ---" && grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null
    done
    for f in /var/spool/cron/crontabs/*; do
        [ -f "$f" ] && echo "--- $f ---" && grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null
    done
    echo

    echoe "${_RED}> /etc/crontab${_R}"
    grep -vE '^\s*#|^\s*$' /etc/crontab 2>/dev/null || echo "  (空)"
    echo

    echoe "${_RED}> /etc/cron.d/${_R}"
    for f in /etc/cron.d/*; do
        [ -f "$f" ] && echo "--- $f ---" && grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null
    done
    echo

    for period in daily hourly monthly weekly; do
        local dir="/etc/cron.${period}"
        if [ -d "$dir" ]; then
            echoe "${_RED}> $dir/${_R}"
            for f in "$dir"/*; do
                [ -f "$f" ] && echo "--- $f ---" && grep -vE '^\s*#|^\s*$' "$f" 2>/dev/null
            done
            echo
        fi
    done
}

# 服务与启动项补全（交互式显示用）
fk_service_startup_enhanced()
{
    _print_bar "服务与启动项（补全）"
    _func_anacron_check
    _func_xinetd_inetd_check
    _func_cron_full_check
}

# --------------------------------------
#        | 日志分析增强 |
# --------------------------------------

# Web日志异常提取
_func_web_log_analysis() {
    echoe "${_RED}> Web日志异常提取${_R}"

    local web_logs=""
    # nginx
    for f in /var/log/nginx/access.log /var/log/nginx/access.log.1; do
        [ -f "$f" ] && web_logs="$web_logs $f"
    done
    # apache
    for f in /var/log/apache2/access.log /var/log/httpd/access_log /var/log/apache2/access.log.1; do
        [ -f "$f" ] && web_logs="$web_logs $f"
    done

    if [ -z "$(echo "$web_logs" | tr -d ' ')" ]; then
        printf "  ${_WAR} 未找到Web访问日志${_R}\n"
        return
    fi

    for logf in $web_logs; do
        echoe "  ${_CYAN}[*] 分析: $logf${_R}"

        # Top IP
        echo "  [Top 10 源IP]"
        awk '{print $1}' "$logf" 2>/dev/null | sort | uniq -c | sort -rn | head -10 | \
            awk '{printf "    %-18s %s次\n", $2, $1}'

        # Top URL
        echo "  [Top 10 URL]"
        awk '{print $7}' "$logf" 2>/dev/null | sort | uniq -c | sort -rn | head -10 | \
            awk '{printf "    %-60s %s次\n", $2, $1}'

        # 4xx/5xx 统计
        echo "  [4xx/5xx 状态码统计]"
        awk '{print $9}' "$logf" 2>/dev/null | grep -E '^[45]' | sort | uniq -c | sort -rn | head -10 | \
            awk '{printf "    %s: %s次\n", $2, $1}'

        # 可疑请求（SQL注入/XSS/路径遍历）
        echo "  [可疑请求]"
        grep -iE '(union.*select|%27|%22|\.\./|\.\.\\\\|/etc/passwd|/proc/self|cmd=|exec=|eval\(|base64_)' "$logf" 2>/dev/null | tail -20 | sed 's/^/    /'
        echo
    done
}

# 数据库日志检查
_func_db_log_check() {
    echoe "${_RED}> 数据库日志检查${_R}"

    # MySQL
    echoe "  ${_CYAN}[*] MySQL${_R}"
    local mysql_conf="/etc/mysql/my.cnf /etc/my.cnf"
    for cf in $mysql_conf; do
        if [ -f "$cf" ]; then
            echo "  配置文件: $cf"
            # 查找日志路径
            grep -E '(log|slow_query|general_log)' "$cf" 2>/dev/null | grep -v '^#' | sed 's/^/    /'
        fi
    done
    # 常见MySQL日志路径
    for ml in /var/log/mysql/error.log /var/log/mysql/slow.log /var/log/mysql/mysql.log /var/lib/mysql/*.err; do
        if [ -f "$ml" ]; then
            printf "  ${_YELLOW}[?] 发现MySQL日志: %s (%s)${_R}\n" "$ml" "$(ls -lh "$ml" 2>/dev/null | awk '{print $5}')"
        fi
    done

    # PostgreSQL
    echoe "  ${_CYAN}[*] PostgreSQL${_R}"
    for pg_log_dir in /var/log/postgresql/ /var/lib/pgsql/data/log/; do
        if [ -d "$pg_log_dir" ]; then
            echo "  日志目录: $pg_log_dir"
            ls -lh "$pg_log_dir" 2>/dev/null | head -10 | sed 's/^/    /'
        fi
    done
    echo
}

# lastb 暴力破解统计
_func_lastb_bruteforce() {
    echoe "${_RED}> lastb 暴力破解统计（失败登录源IP TOP20）${_R}"
    if command -v lastb >/dev/null 2>&1; then
        lastb 2>/dev/null | grep -oP '\d+\.\d+\.\d+\.\d+' | sort | uniq -c | sort -rn | head -20 | \
            awk '{printf "  [%s] %-18s %s次\n", ($1>100?"🔴":"🟡"), $2, $1}'
    else
        printf "  ${_WAR} lastb 命令不可用${_R}\n"
    fi
    echo
}

# 日志分析增强（交互式显示用）
fk_log_analysis_enhanced()
{
    _print_bar "日志分析增强"
    _func_web_log_analysis
    _func_db_log_check
    _func_lastb_bruteforce
}

# --------------------------------------
#        | 文件系统增强 |
# --------------------------------------

# 最近修改的系统文件
_func_recent_system_files() {
    echoe "${_RED}> 最近3天修改的系统文件 (/etc /usr/bin /usr/sbin)${_R}"
    find /etc /usr/bin /usr/sbin -mtime -3 -type f 2>/dev/null | while read f; do
        local mt=$(stat -c '%y' "$f" 2>/dev/null | cut -d. -f1)
        printf "  %s  %s\n" "$mt" "$f"
    done | sort -r | head -100
    echo
}

# /tmp 和 /dev/shm 下的可执行文件（含hash）
_func_tmp_shm_executables() {
    echoe "${_RED}> /tmp /var/tmp /dev/shm 可执行文件（含hash）${_R}"
    find /tmp /var/tmp /dev/shm -type f -executable 2>/dev/null | while read f; do
        local sz=$(ls -lh "$f" 2>/dev/null | awk '{print $5}')
        local mt=$(stat -c '%y' "$f" 2>/dev/null | cut -d. -f1)
        local hash=""
        if command -v sha256sum >/dev/null 2>&1; then
            hash=$(sha256sum "$f" 2>/dev/null | awk '{print $1}')
        elif command -v md5sum >/dev/null 2>&1; then
            hash=$(md5sum "$f" 2>/dev/null | awk '{print $1}')
        fi
        printf "  ${_ORANGE}[!] %-50s 大小:%-8s 修改:%s hash:%s${_R}\n" "$f" "$sz" "$mt" "$hash"
    done
    echo
}

# 文件系统增强（交互式显示用）
fk_filesystem_enhanced()
{
    _print_bar "文件系统增强"
    _func_recent_system_files
    _func_tmp_shm_executables
}

# --------------------------------------
#        | IR 全量取证收集 |
# --------------------------------------

fk_ir_collect()
{
    local COLLECT_DIR="$1"
    mkdir -p "$COLLECT_DIR/1_volatile" "$COLLECT_DIR/2_accounts" "$COLLECT_DIR/3_persistence" "$COLLECT_DIR/4_backdoor" "$COLLECT_DIR/5_system" "$COLLECT_DIR/6_logs" "$COLLECT_DIR/7_filesystem" "$COLLECT_DIR/whoamicheck"
    [ "$?" -eq 0 ] || return 1
    _IR_LOG="$COLLECT_DIR/collection.log"

    echo "[=== 取证收集开始 $(date) ===]" | tee -a "$_IR_LOG"
    echo "主机: $(hostname) | 内核: $(uname -r) | 收集者 UID: $UID" >> "$_IR_LOG"
    _ir_run "collector_context" "id; umask; date -Ins; echo \"SCRIPT=$IR_SCRIPT\"; sha256sum \"$IR_SCRIPT\" 2>/dev/null; echo '=== tools ==='; for c in bash timeout tar gzip sha256sum ss netstat lsof iptables iptables-save ip6tables-save nft ufw sshd systemctl dpkg debsums unhide docker pm2 nginx journalctl; do printf '%-18s ' \"\$c\"; command -v \"\$c\" || echo MISSING; done" "$COLLECT_DIR/collector_context.txt"

    # ===== 1. 网络（最易失） =====
    echoe "${_CYAN}[1/9] 收集网络连接信息（最易失）...${_R}"
    _ir_run "netstat" "netstat -antulp" "$COLLECT_DIR/1_volatile/netstat.txt"
    _ir_run "ss" "ss -antup" "$COLLECT_DIR/1_volatile/ss.txt"
    _ir_run "ss_listen" "ss -lntup" "$COLLECT_DIR/1_volatile/ss_listen.txt"
    _ir_run "arp" "arp -an" "$COLLECT_DIR/1_volatile/arp.txt"
    _ir_run "route" "ip route; echo '--- IPv6 ---'; ip -6 route" "$COLLECT_DIR/1_volatile/route.txt"
    _ir_run "ip_address" "ip -br addr; echo '--- addresses ---'; ip addr" "$COLLECT_DIR/1_volatile/ip_address.txt"
    _ir_run "ip_neigh" "ip neigh" "$COLLECT_DIR/1_volatile/ip_neigh.txt"
    _ir_run "hosts_resolver" "for f in /etc/hosts /etc/resolv.conf /etc/nsswitch.conf; do echo \"=== \$f ===\"; cat \"\$f\" 2>/dev/null; done" "$COLLECT_DIR/1_volatile/hosts_resolver.txt"
    _ir_run "/proc/net/tcp" "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null" "$COLLECT_DIR/1_volatile/proc_net_tcp.txt"
    _ir_run "/proc/net/udp" "cat /proc/net/udp /proc/net/udp6 2>/dev/null" "$COLLECT_DIR/1_volatile/proc_net_udp.txt"
    _ir_run "iptables" "iptables -L -n -v 2>/dev/null" "$COLLECT_DIR/1_volatile/iptables.txt"
    _ir_run "iptables_save" "iptables-save 2>/dev/null" "$COLLECT_DIR/1_volatile/iptables_save.txt"
    _ir_run "ip6tables_save" "ip6tables-save 2>/dev/null" "$COLLECT_DIR/1_volatile/ip6tables_save.txt"
    _ir_run "nft_ruleset" "nft list ruleset 2>/dev/null" "$COLLECT_DIR/1_volatile/nft_ruleset.txt"
    _ir_run "ufw_status" "ufw status verbose 2>/dev/null" "$COLLECT_DIR/1_volatile/ufw_status.txt"

    # ===== 2. 进程（高易失） =====
    echoe "${_CYAN}[2/9] 收集进程信息（高易失）...${_R}"
    _ir_run "ps_aux" "ps auxww" "$COLLECT_DIR/1_volatile/processes.txt"
    _ir_run "ps_ef" "ps -ef" "$COLLECT_DIR/1_volatile/ps_ef.txt"
    _ir_run "lsof" "lsof -nP -l +c 15 2>/dev/null" "$COLLECT_DIR/1_volatile/lsof.txt"
    _ir_run "lsof_deleted" "lsof -nP +L1 2>/dev/null" "$COLLECT_DIR/1_volatile/lsof_deleted.txt"
    _ir_run "top" "top -bn1" "$COLLECT_DIR/1_volatile/top.txt"

    echoe "${_CYAN}  深度采集 /proc ...${_R}"
    > "$COLLECT_DIR/1_volatile/proc_exe_links.txt"
    > "$COLLECT_DIR/1_volatile/proc_maps.txt"
    > "$COLLECT_DIR/1_volatile/proc_environ.txt"
    > "$COLLECT_DIR/1_volatile/proc_fd.txt"
    > "$COLLECT_DIR/1_volatile/proc_cmdline.txt"
    > "$COLLECT_DIR/1_volatile/proc_status.txt"
    > "$COLLECT_DIR/1_volatile/proc_cgroup.txt"
    > "$COLLECT_DIR/1_volatile/proc_cwd_root.txt"

    _ir_step proc_details "$IR_PROC" bash -c '. "$1" || exit 2; _ir_proc "$2"' ir-proc "$IR_SCRIPT" "$COLLECT_DIR" || :

    # ===== 3. 账号 =====
    echoe "${_CYAN}[3/9] 收集账号信息...${_R}"
    _ir_run "passwd" "cat /etc/passwd" "$COLLECT_DIR/2_accounts/passwd.txt"
    printf "%s\n" "[SKIP] 原始口令散列不写入取证包" > "$COLLECT_DIR/2_accounts/shadow.txt"
    _ir_run "group" "cat /etc/group" "$COLLECT_DIR/2_accounts/group.txt"
    _ir_run "last" "last -i" "$COLLECT_DIR/2_accounts/last.txt"
    _ir_run "lastlog" "lastlog" "$COLLECT_DIR/2_accounts/lastlog.txt"
    _ir_run "who" "who -a" "$COLLECT_DIR/2_accounts/who.txt"
    _ir_run "UID0" "awk -F: '\$3==0{print \$1}' /etc/passwd" "$COLLECT_DIR/2_accounts/uid0_accounts.txt"
    _ir_run "sudoers" "cat /etc/sudoers 2>/dev/null" "$COLLECT_DIR/2_accounts/sudoers.txt"
    _ir_run "sudoers_all" "for f in /etc/sudoers /etc/sudoers.d/*; do [ -f \"\$f\" ] || continue; echo \"=== \$f ===\"; cat \"\$f\" 2>/dev/null; done" "$COLLECT_DIR/2_accounts/sudoers_all.txt"
    _ir_run "ssh_keys" "find / -type f -name authorized_keys -exec ls -lan {} \\; -exec cat {} \\; 2>/dev/null" "$COLLECT_DIR/2_accounts/ssh_authorized_keys.txt"
    _ir_run "empty_password" "awk -F: '\$2==\"\"' /etc/shadow 2>/dev/null" "$COLLECT_DIR/2_accounts/empty_password_accounts.txt"
    _ir_run "sshd_config" "grep -E '^\\s*(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|UsePAM|Port|AllowUsers|DenyUsers|PermitEmptyPasswords|MaxAuthTries)' /etc/ssh/sshd_config 2>/dev/null" "$COLLECT_DIR/2_accounts/sshd_config_audit.txt"
    _ir_run "sshd_effective" "sshd -T 2>/dev/null" "$COLLECT_DIR/2_accounts/sshd_config_effective.txt"
    _ir_run "sshd_configs_all" "for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do [ -f \"\$f\" ] || continue; echo \"=== \$f ===\"; cat \"\$f\" 2>/dev/null; done" "$COLLECT_DIR/2_accounts/sshd_config_files.txt"
    _ir_run "pam_config" "find /etc/pam.d -maxdepth 1 -type f -print -exec cat {} \\; 2>/dev/null" "$COLLECT_DIR/2_accounts/pam_config.txt"
    _ir_run "login_defs" "cat /etc/login.defs /etc/security/pwquality.conf /etc/security/faillock.conf 2>/dev/null" "$COLLECT_DIR/2_accounts/login_policy.txt"
    _ir_run "account_status" "while IFS=: read -r u rest; do echo \"=== \$u ===\"; passwd -S \"\$u\" 2>&1; chage -l \"\$u\" 2>&1; done < /etc/passwd" "$COLLECT_DIR/2_accounts/account_status.txt"
    _ir_run "lastb" "lastb 2>/dev/null | head -200" "$COLLECT_DIR/2_accounts/lastb.txt"

    # ===== 4. 持久化 =====
    echoe "${_CYAN}[4/9] 收集持久化机制...${_R}"
    _ir_run "crontab_root" "crontab -l 2>/dev/null" "$COLLECT_DIR/3_persistence/crontab_root.txt"
    _ir_run "crontab_system" "cat /etc/crontab" "$COLLECT_DIR/3_persistence/crontab_system.txt"
    _ir_run "cron_d" "ls -la /etc/cron.d/ 2>/dev/null && cat /etc/cron.d/* 2>/dev/null" "$COLLECT_DIR/3_persistence/cron_d.txt"
    _ir_run "cron_daily" "ls -la /etc/cron.daily/ 2>/dev/null && cat /etc/cron.daily/* 2>/dev/null" "$COLLECT_DIR/3_persistence/cron_daily.txt"
    _ir_run "cron_hourly" "ls -la /etc/cron.hourly/ 2>/dev/null && cat /etc/cron.hourly/* 2>/dev/null" "$COLLECT_DIR/3_persistence/cron_hourly.txt"
    _ir_run "cron_monthly" "ls -la /etc/cron.monthly/ 2>/dev/null && cat /etc/cron.monthly/* 2>/dev/null" "$COLLECT_DIR/3_persistence/cron_monthly.txt"
    _ir_run "cron_weekly" "ls -la /etc/cron.weekly/ 2>/dev/null && cat /etc/cron.weekly/* 2>/dev/null" "$COLLECT_DIR/3_persistence/cron_weekly.txt"
    _ir_run "var_spool_cron" "ls -laR /var/spool/cron/ 2>/dev/null && cat /var/spool/cron/crontabs/* 2>/dev/null && cat /var/spool/cron/* 2>/dev/null" "$COLLECT_DIR/3_persistence/var_spool_cron.txt"
    _ir_run "anacrontab" "cat /etc/anacrontab 2>/dev/null" "$COLLECT_DIR/3_persistence/anacrontab.txt"
    _ir_run "anacron_spool" "ls -la /var/spool/anacron/ 2>/dev/null && cat /var/spool/anacron/* 2>/dev/null" "$COLLECT_DIR/3_persistence/anacron_spool.txt"
    _ir_run "xinetd" "ls -la /etc/xinetd.d/ 2>/dev/null && cat /etc/xinetd.d/* 2>/dev/null" "$COLLECT_DIR/3_persistence/xinetd.txt"
    _ir_run "inetd" "cat /etc/inetd.conf 2>/dev/null" "$COLLECT_DIR/3_persistence/inetd.txt"
    _ir_run "systemd_enabled" "systemctl list-unit-files --state=enabled 2>/dev/null" "$COLLECT_DIR/3_persistence/systemd_enabled.txt"
    _ir_run "systemd_running" "systemctl list-units --type=service --state=running 2>/dev/null" "$COLLECT_DIR/3_persistence/systemd_running.txt"
    _ir_run "initd" "ls -la /etc/init.d/ 2>/dev/null" "$COLLECT_DIR/3_persistence/initd.txt"
    _ir_run "rc_local" "cat /etc/rc.local 2>/dev/null" "$COLLECT_DIR/3_persistence/rc_local.txt"
    _ir_run "rc3d_gates" "ls -la /etc/rc.d/rc3.d/ 2>/dev/null" "$COLLECT_DIR/3_persistence/rc3d.txt"
    _ir_run "profile_d" "ls -la /etc/profile.d/ 2>/dev/null && cat /etc/profile.d/*.sh 2>/dev/null" "$COLLECT_DIR/3_persistence/profile_d.txt"
    _ir_run "ld_so_preload" "cat /etc/ld.so.preload 2>/dev/null" "$COLLECT_DIR/3_persistence/ld_so_preload.txt"
    _ir_run "ld_so_conf" "cat /etc/ld.so.conf 2>/dev/null && cat /etc/ld.so.conf.d/* 2>/dev/null" "$COLLECT_DIR/3_persistence/ld_so_conf.txt"
    _ir_run "systemd_timers" "systemctl list-timers --all 2>/dev/null" "$COLLECT_DIR/3_persistence/systemd_timers.txt"
    _ir_run "systemd_unit_contents" "systemctl list-unit-files --type=service --state=enabled --no-legend 2>/dev/null | awk '{print \$1}' | while read -r u; do echo \"=== \$u ===\"; systemctl cat \"\$u\" --no-pager 2>&1; done" "$COLLECT_DIR/3_persistence/systemd_unit_contents.txt"
    _ir_run "initd_contents" "for f in /etc/init.d/*; do [ -f \"\$f\" ] || continue; echo \"=== \$f ===\"; cat \"\$f\" 2>/dev/null; done" "$COLLECT_DIR/3_persistence/initd_contents.txt"

    # ===== 4b. 持久化增强项（v8.1+ 新增） =====
    echoe "${_CYAN}  持久化增强检测（v8.1+）...${_R}"

    # 用户级 bashrc/profile 劫持
    _ir_run "bashrc_profile" \
      "for u in /root /home/*; do echo \"=== \$u/.bashrc ===\"; cat \$u/.bashrc 2>/dev/null; echo \"=== \$u/.profile ===\"; cat \$u/.profile 2>/dev/null; echo \"=== \$u/.zshrc ===\"; cat \$u/.zshrc 2>/dev/null; done" \
      "$COLLECT_DIR/3_persistence/bashrc_profile.txt"
    _ir_run "shell_startup_extra" \
      "for f in /etc/profile /etc/bash.bashrc; do echo \"=== \$f ===\"; cat \"\$f\" 2>/dev/null; done; for u in /root /home/*; do for n in .bash_profile .bash_login .bash_aliases; do f=\"\$u/\$n\"; [ -f \"\$f\" ] || continue; echo \"=== \$f ===\"; cat \"\$f\" 2>/dev/null; done; done" \
      "$COLLECT_DIR/3_persistence/shell_startup_extra.txt"

    # 用户级 systemd 用户服务
    _ir_run "user_systemd" \
      "for u in /root /home/*; do ls -laR \"\$u/.config/systemd/user/\" 2>/dev/null; done" \
      "$COLLECT_DIR/3_persistence/user_systemd.txt"
    _ir_run "user_systemd_contents" \
      "find /root/.config/systemd /home -path '*/.config/systemd/*' -type f -print -exec cat {} \\; 2>/dev/null" \
      "$COLLECT_DIR/3_persistence/user_systemd_contents.txt"

    # 内核模块持久化
    _ir_run "modules_load" \
      "cat /etc/modules-load.d/*.conf 2>/dev/null; cat /etc/modules 2>/dev/null; ls /etc/modprobe.d/*.conf 2>/dev/null" \
      "$COLLECT_DIR/3_persistence/modules_load.txt"
    _ir_run "modprobe_config" \
      "find /etc/modprobe.d -maxdepth 1 -type f -name '*.conf' -print -exec cat {} \\; 2>/dev/null" \
      "$COLLECT_DIR/3_persistence/modprobe_config.txt"

    # XDG 自动启动
    _ir_run "xdg_autostart" \
      "ls -la /etc/xdg/autostart/ 2>/dev/null; for u in /root /home/*; do ls -la \"\$u/.config/autostart/\" 2>/dev/null; done" \
      "$COLLECT_DIR/3_persistence/xdg_autostart.txt"

    # 包管理器 hook 劫持
    _ir_run "pkg_hooks" \
      "ls -la /etc/apt/apt.conf.d/ 2>/dev/null; ls -la /etc/yum.repos.d/ 2>/dev/null; ls -la /etc/dnf/dnf.conf 2>/dev/null" \
      "$COLLECT_DIR/3_persistence/pkg_hooks.txt"
    _ir_run "package_hook_contents" \
      "find /etc/apt/apt.conf.d /etc/apt/apt.conf /etc/yum.repos.d /etc/dnf -maxdepth 2 -type f -print -exec cat {} \\; 2>/dev/null" \
      "$COLLECT_DIR/3_persistence/package_hook_contents.txt"


    # ===== 5. 系统 =====
    echoe "${_CYAN}[5/9] 收集系统信息...${_R}"
    _ir_run "system_info" "uname -a && hostname && cat /etc/os-release && date && uptime" "$COLLECT_DIR/5_system/system_info.txt"
    _ir_run "dmesg" "dmesg 2>/dev/null" "$COLLECT_DIR/5_system/dmesg.txt"
    _ir_run "mount" "mount" "$COLLECT_DIR/5_system/mount.txt"
    _ir_run "lsmod" "lsmod" "$COLLECT_DIR/5_system/lsmod.txt"
    _ir_run "env" "compgen -e" "$COLLECT_DIR/5_system/env.txt"
    _ir_run "docker_ps" "docker ps -a 2>/dev/null" "$COLLECT_DIR/5_system/docker_ps.txt"
    _ir_run "docker_ps_full" "docker ps -a --no-trunc 2>/dev/null" "$COLLECT_DIR/5_system/docker_ps_full.txt"
    _ir_run "docker_inspect" "ids=\$(docker ps -aq 2>/dev/null); [ -n \"\$ids\" ] && docker inspect \$ids 2>/dev/null" "$COLLECT_DIR/5_system/docker_inspect.json"
    _ir_run "docker_logs_tail" "for id in \$(docker ps -aq 2>/dev/null); do echo \"=== CONTAINER \$id ===\"; docker logs --tail 2000 \"\$id\" 2>&1; done" "$COLLECT_DIR/5_system/docker_logs_tail2000.txt"
    _ir_run "docker_inventory" "docker network ls 2>/dev/null; docker volume ls 2>/dev/null; docker images --digests --no-trunc 2>/dev/null" "$COLLECT_DIR/5_system/docker_inventory.txt"
    _ir_run "pm2_processes" "pm2 list 2>/dev/null; pm2 jlist 2>/dev/null" "$COLLECT_DIR/5_system/pm2_processes.json.txt"
    _ir_run "pm2_logs" "pm2 logs --nostream --lines 2000 2>/dev/null" "$COLLECT_DIR/6_logs/pm2_logs_tail2000.txt"
    _ir_run "copy_pm2_logs" "mkdir -p \"$COLLECT_DIR/6_logs/raw_pm2\"; find /root/.pm2/logs -maxdepth 1 -type f -size -100M -exec cp -a -t \"$COLLECT_DIR/6_logs/raw_pm2\" -- {} + 2>/dev/null; chmod -R go-rwx \"$COLLECT_DIR/6_logs/raw_pm2\" 2>/dev/null" "$COLLECT_DIR/6_logs/copy_pm2_logs.txt"
    _ir_run "kube_pods" "kubectl get pods -A 2>/dev/null" "$COLLECT_DIR/5_system/kube_pods.txt"

    # ===== 6. 文件/权限 =====
    echoe "${_CYAN}[6/9] 收集文件与权限信息...${_R}"
    _ir_run "suid" "find / -perm -4000 -type f 2>/dev/null" "$COLLECT_DIR/4_backdoor/suid_files.txt"
    _ir_run "sgid" "find / -perm -2000 -type f 2>/dev/null" "$COLLECT_DIR/4_backdoor/sgid_files.txt"
    _ir_run "world_writable" "find / -perm -o+w -type f 2>/dev/null" "$COLLECT_DIR/7_filesystem/world_writable.txt"
    _ir_run "world_writable_dirs" "find / -type d -perm -o+w ! -perm -1000 2>/dev/null" "$COLLECT_DIR/7_filesystem/world_writable_dirs_nosticky.txt"
    _ir_run "tmp_exec" "find /tmp /var/tmp /dev/shm -type f -executable 2>/dev/null" "$COLLECT_DIR/7_filesystem/tmp_executable.txt"
    _ir_run "tmp_exec_hash" "find /tmp /var/tmp /dev/shm -type f -executable -exec sha256sum {} \\; 2>/dev/null" "$COLLECT_DIR/7_filesystem/tmp_executable_hash.txt"
    _ir_run "hidden_dirs" "find / -name '.*' -type d 2>/dev/null | grep -v '/proc\|/sys\|\.pnpm\|node_modules\|\.git\|\.cache\|\.github'" "$COLLECT_DIR/7_filesystem/hidden_dirs.txt"
    _ir_run "recent_modified" "find / -type f -mtime -3 2>/dev/null | grep -v '/proc\|/sys\|/dev\|/run'" "$COLLECT_DIR/7_filesystem/recent_modified.txt"
    _ir_run "recent_system_modified" "find /etc /usr/bin /usr/sbin -mtime -3 -type f 2>/dev/null" "$COLLECT_DIR/7_filesystem/recent_system_modified.txt"
    _ir_run "capabilities" "getcap -r / 2>/dev/null" "$COLLECT_DIR/4_backdoor/capabilities.txt"
    _ir_run "rpm_verify" "rpm -Va 2>/dev/null | head -100" "$COLLECT_DIR/4_backdoor/rpm_verify.txt"
    _ir_run "debsums_check" "debsums -c 2>/dev/null | head -100" "$COLLECT_DIR/4_backdoor/debsums_check.txt"
    _ir_run "dpkg_verify" "command -v dpkg >/dev/null 2>&1 && dpkg -V" "$COLLECT_DIR/4_backdoor/dpkg_verify.txt"
    _ir_run "gates_trojan" "ls -la /etc/rc.d/rc3.d/S97* /etc/rc.d/init.d/DbSecurity* /etc/rc.d/init.d/selinux /usr/bin/bsd-port /usr/bin/dpkgd /usr/bin/.sshd 2>/dev/null" "$COLLECT_DIR/4_backdoor/gates_trojan.txt"
    _ir_run "unhide" "unhide proc 2>/dev/null; unhide tcp 2>/dev/null" "$COLLECT_DIR/4_backdoor/unhide.txt"
    _ir_run "ssh_softlink" "ls -la /tmp/su /tmp/chsh /tmp/chfn /dev/shm/su 2>/dev/null" "$COLLECT_DIR/4_backdoor/ssh_softlink.txt"
    _ir_run "openssh_integrity" "stat /usr/sbin/sshd 2>/dev/null; rpm -Vf /usr/sbin/sshd 2>/dev/null; dpkg -V openssh-server 2>/dev/null" "$COLLECT_DIR/4_backdoor/openssh_integrity.txt"
    _ir_run "pam_integrity" "stat /lib64/security/pam_unix.so /lib/security/pam_unix.so 2>/dev/null; rpm -V pam 2>/dev/null; dpkg -V libpam-modules 2>/dev/null" "$COLLECT_DIR/4_backdoor/pam_integrity.txt"

    # ===== 7. Web/日志 =====
    echoe "${_CYAN}[7/9] 收集Web与日志信息...${_R}"
    _ir_run "web_dirs" "ls -laR /var/www/ 2>/dev/null" "$COLLECT_DIR/6_logs/web_directory.txt"
    _ir_run "web_wwwroot" "ls -laR /www/wwwroot/ 2>/dev/null" "$COLLECT_DIR/6_logs/web_wwwroot.txt"
    _ir_run "nginx_conf" "cat /etc/nginx/nginx.conf 2>/dev/null" "$COLLECT_DIR/6_logs/nginx_conf.txt"
    _ir_run "nginx_effective" "nginx -T 2>&1" "$COLLECT_DIR/6_logs/nginx_effective.txt"
    _ir_run "nginx_config_bundle" "mkdir -p \"$COLLECT_DIR/6_logs/raw_nginx_config\"; cp -a /etc/nginx/. \"$COLLECT_DIR/6_logs/raw_nginx_config/\" 2>/dev/null; chmod -R go-rwx \"$COLLECT_DIR/6_logs/raw_nginx_config\" 2>/dev/null" "$COLLECT_DIR/6_logs/nginx_config_copy.txt"
    _ir_run "copy_nginx_logs" "mkdir -p \"$COLLECT_DIR/6_logs/raw_nginx\"; find /var/log/nginx -maxdepth 1 -type f -size -100M \\( -name 'access.log*' -o -name 'error.log*' \\) -exec cp -a -t \"$COLLECT_DIR/6_logs/raw_nginx\" -- {} + 2>/dev/null; chmod -R go-rwx \"$COLLECT_DIR/6_logs/raw_nginx\" 2>/dev/null" "$COLLECT_DIR/6_logs/copy_nginx_logs.txt"
    _ir_run "apache_conf" "cat /etc/httpd/conf/httpd.conf 2>/dev/null; cat /etc/apache2/apache2.conf 2>/dev/null" "$COLLECT_DIR/6_logs/apache_conf.txt"
    _ir_run "nginx_access_top_ip" "awk '{print \$1}' /var/log/nginx/access.log 2>/dev/null | sort | uniq -c | sort -rn | head -20" "$COLLECT_DIR/6_logs/nginx_access_top_ip.txt"
    _ir_run "nginx_access_top_url" "awk '{print \$7}' /var/log/nginx/access.log 2>/dev/null | sort | uniq -c | sort -rn | head -20" "$COLLECT_DIR/6_logs/nginx_access_top_url.txt"
    _ir_run "nginx_access_errors" "awk '{print \$9}' /var/log/nginx/access.log 2>/dev/null | grep -E '^[45]' | sort | uniq -c | sort -rn | head -10" "$COLLECT_DIR/6_logs/nginx_access_errors.txt"
    _ir_run "apache_access_top_ip" "awk '{print \$1}' /var/log/apache2/access.log /var/log/httpd/access_log 2>/dev/null | sort | uniq -c | sort -rn | head -20" "$COLLECT_DIR/6_logs/apache_access_top_ip.txt"
    _ir_run "apache_access_errors" "awk '{print \$9}' /var/log/apache2/access.log /var/log/httpd/access_log 2>/dev/null | grep -E '^[45]' | sort | uniq -c | sort -rn | head -10" "$COLLECT_DIR/6_logs/apache_access_errors.txt"
    _ir_run "web_suspicious_requests" "grep -iE '(union.*select|%27|%22|\.\./|/etc/passwd|/proc/self|cmd=|exec=|eval\\(|base64_)' /var/log/nginx/access.log /var/log/apache2/access.log /var/log/httpd/access_log 2>/dev/null | tail -50" "$COLLECT_DIR/6_logs/web_suspicious_requests.txt"
    _ir_run "mysql_log" "ls -la /var/log/mysql/ 2>/dev/null; cat /etc/mysql/my.cnf /etc/my.cnf 2>/dev/null | grep -E '(log|slow_query|general_log)'" "$COLLECT_DIR/6_logs/mysql_log.txt"
    _ir_run "postgresql_log" "ls -la /var/log/postgresql/ /var/lib/pgsql/data/log/ 2>/dev/null" "$COLLECT_DIR/6_logs/postgresql_log.txt"

    _ir_run "auth_log" "cat /var/log/auth.log 2>/dev/null" "$COLLECT_DIR/6_logs/auth_log.txt"
    _ir_run "secure_log" "cat /var/log/secure 2>/dev/null" "$COLLECT_DIR/6_logs/secure_log.txt"
    _ir_run "syslog" "cat /var/log/syslog 2>/dev/null | tail -2000" "$COLLECT_DIR/6_logs/syslog.txt"
    _ir_run "messages" "cat /var/log/messages 2>/dev/null | tail -2000" "$COLLECT_DIR/6_logs/messages.txt"
    _ir_run "copy_auth_logs" "mkdir -p \"$COLLECT_DIR/6_logs/raw_auth\"; find /var/log -maxdepth 1 -type f -size -100M \\( -name 'auth.log*' -o -name 'secure*' -o -name 'btmp*' -o -name 'wtmp*' -o -name 'lastlog*' \\) -exec cp -a -t \"$COLLECT_DIR/6_logs/raw_auth\" -- {} + 2>/dev/null; chmod -R go-rwx \"$COLLECT_DIR/6_logs/raw_auth\" 2>/dev/null" "$COLLECT_DIR/6_logs/copy_auth_logs.txt"
    _ir_run "copy_system_logs" "mkdir -p \"$COLLECT_DIR/6_logs/raw_system\"; find /var/log -maxdepth 1 -type f -size -100M \\( -name 'syslog*' -o -name 'messages*' -o -name 'kern.log*' -o -name 'daemon.log*' -o -name 'debug*' \\) -exec cp -a -t \"$COLLECT_DIR/6_logs/raw_system\" -- {} + 2>/dev/null; chmod -R go-rwx \"$COLLECT_DIR/6_logs/raw_system\" 2>/dev/null" "$COLLECT_DIR/6_logs/copy_system_logs.txt"
    _ir_run "journal_auth" "echo '=== auth/sudo/systemd-logind last 7 days ==='; journalctl --no-pager -o short-iso -u ssh -u sshd -u sudo -u systemd-logind --since '7 days ago' 2>/dev/null; echo '=== boot warnings ==='; journalctl -b -p warning --no-pager -o short-iso 2>/dev/null" "$COLLECT_DIR/6_logs/journal_auth_boot_warnings.txt"
    _ir_run "log_inventory" "find /var/log -maxdepth 1 -type f -printf '%p\\t%s bytes\\t%TY-%Tm-%TdT%TH:%TM:%TS\\n' 2>/dev/null; echo '=== journal disk ==='; journalctl --disk-usage 2>/dev/null" "$COLLECT_DIR/6_logs/log_inventory.txt"
    _ir_run "wtmp" "last -f /var/log/wtmp 2>/dev/null" "$COLLECT_DIR/6_logs/wtmp.txt"
    _ir_run "btmp" "lastb -f /var/log/btmp 2>/dev/null | head -100" "$COLLECT_DIR/6_logs/btmp.txt"
    _ir_run "lastb_bruteforce" "lastb 2>/dev/null | grep -oP '\\d+\\.\\d+\\.\\d+\\.\\d+' | sort | uniq -c | sort -rn | head -30" "$COLLECT_DIR/6_logs/lastb_bruteforce.txt"
    _ir_run "bash_history" "find /home /root -type f -name '.*sh_history' -exec echo '=== {} ===' \\; -exec cat {} \\; 2>/dev/null" "$COLLECT_DIR/6_logs/bash_history.txt"


    # ===== 9. 勒索病毒 + 供应链风险检测（v3.0-switch 新增） =====
    echoe "${_CYAN}[9/9] 勒索病毒与供应链风险检测...${_R}"

    # 勒索信文件搜索
    _ir_run "ransom_notes" \
      "find /home /root /tmp /opt /var /etc -maxdepth 4 -type f \\
        \\( -iname 'README*.txt' -o -iname 'HowToDecrypt*' -o -iname 'DECRYPT*' \\
           -o -iname 'RECOVERY*' -o -iname 'HELP_DECRYPT*' -o -iname 'FILES_ENCRYPTED*' \\
           -o -iname 'RESTORE*.txt' -o -iname 'INFECTED*' -o -iname 'RECOVER_FILES*' \\
           -o -iname 'HOW_TO_DECRYPT*' \\) 2>/dev/null" \
      "$COLLECT_DIR/7_filesystem/ransom_notes.txt"

    # 加密扩展名扫描
    _ir_run "encrypted_extensions" \
      "find /home /root /tmp /opt /mnt -maxdepth 5 -type f \\
        \\( -iname '*.phobos' -o -iname '*.mallox' -o -iname '*.hunters' -o -iname '*.hunters2' \\
           -o -iname '*.beast' -o -iname '*.medusalocker' -o -iname '*.babyk' -o -iname '*.sorry' \\
           -o -iname '*.hive' -o -iname '*.encrypted' -o -iname '*.locked' -o -iname '*.cry' \\
           -o -iname '*.onion' -o -iname '*.enc' \\) 2>/dev/null" \
      "$COLLECT_DIR/7_filesystem/encrypted_extensions.txt"

    # 第三方远程工具检测
    _ir_run "remote_tools" \
      "echo '=== 进程检测 ==='; ps aux 2>/dev/null | grep -iE 'teamviewer|anydesk|splashtop|rustdesk|vnc|tightvnc|ultravnc|nomachine|xrdp' | grep -v grep; \
       echo '=== 端口检测 ==='; ss -tlnp 2>/dev/null | grep -E '5938|7070|2112|2111|4000|590[0-9]' | head -20; \
       echo '=== 安装检测 ==='; which teamviewer anydesk rustdesk vncserver xrdp 2>/dev/null" \
      "$COLLECT_DIR/5_system/remote_tools.txt"
    _ir_run "security_tooling" \
      "echo '=== related processes ==='; ps auxww 2>/dev/null | grep -iE 'gophish|adaptix|cobalt|teamserver|tor |obfs4|redsocks|streamlit|qingfeng|robin|openclaw|chat2api|serve[.]js' | grep -v grep; \
       echo '=== related listeners ==='; ss -lntup 2>/dev/null; \
       echo '=== retained directories ==='; for d in /opt/gophish /opt/cobaltstrike /opt/cobaltstrike47 /home/ubuntu/AdaptixC2-main /opt/qingfeng-cs /home/ubuntu/robin /root/.openclaw /root/.pm2 /home/ubuntu/ai-ppt-vue-3-vite-tailwindcss; do [ -e \"\$d\" ] && ls -lad \"\$d\" 2>/dev/null; done; true" \
      "$COLLECT_DIR/5_system/security_tooling.txt"

    # 虚拟化/容器环境检测
    _ir_run "vm_check" \
      "echo '=== 虚拟化环境 ==='; systemd-detect-virt 2>/dev/null; \
       echo '=== ESXi检测 ==='; [ -f /etc/vmware/esx.conf ] && cat /etc/vmware/esx.conf 2>/dev/null; \
       echo '=== Docker ==='; docker info 2>/dev/null | head -5; \
       echo '=== 容器标记 ==='; cat /proc/1/cgroup 2>/dev/null | grep -E 'docker|kubepods' | head -5" \
      "$COLLECT_DIR/5_system/virtualization_check.txt"

    # ===== 8. 合并原有输出 =====
    echoe "${_CYAN}[8/9] 合并原有检测结果...${_R}"
    if [ -d "$OUTPUT" ]; then
        _ir_step merge "$IR_SHORT" cp -R "$OUTPUT/." "$COLLECT_DIR/whoamicheck/" || :
    fi

    echo "[=== 取证阶段结束 $(date) ===]" | tee -a "$_IR_LOG"
}

# --------------------------------------
#        | IR 打包 |
# --------------------------------------

_ir_archive() {
    local src=$1 name=$2 base=$3 final="$3/$2.tar.gz" part="$3/$2.tar.gz.partial"
    local digest target
    for target in "$final" "$part" "$final.sha256" "$final.sha256.partial" "$final.status.log"; do
        if [[ -e $target || -L $target ]]; then echo "同名文件已存在，停止打包: $target" >&2; return 1; fi
    done
    # 停止修改包内日志。校验、压缩及哈希共用单独的时限。
    IR_LOGFILE="$final.status.log"; IR_TIMINGS=''; IR_PHASE=archive
    IR_DEADLINE=$((SECONDS+IR_PACK))
    _ir_step archive_create "$IR_PACK" tar -czf "$part" -C "$base" "$name" || return 1
    [[ -s $part ]] || return 1
    _ir_step archive_verify "$IR_PACK" tar -tzf "$part" >/dev/null || return 1
    _ir_step archive_hash "$IR_PACK" sha256sum "$part" > "$final.sha256.partial" || return 1
    read -r digest _ < "$final.sha256.partial" || return 1
    [[ $digest =~ ^[[:xdigit:]]{64}$ ]] || return 1
    printf '%s  %s.tar.gz\n' "$digest" "$name" > "$final.sha256.partial" || return 1
    mv -n "$part" "$final" && [[ ! -e $part ]] || return 1
    mv -n "$final.sha256.partial" "$final.sha256" && [[ ! -e $final.sha256.partial ]] || return 1
    _ir_notice "已验证归档 $final，保留原始目录 $src"
}

fk_irpack() {
    _print_bar "IR证据打包"
    if (( EUID != 0 )); then
        echo "全量采集需要管理员权限，未开始采集。" >&2
        return 1
    fi
    _ir_init "$1" || return $?
    umask 077
    local started_utc node IR_DIR_NAME IR_COLLECT_DIR
    started_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    node=$(hostname 2>/dev/null) || node=unknown
    node=${node//[^a-zA-Z0-9._-]/_}
    if [[ -L $IR_OUTPUT_DIR ]] || ! mkdir -p "$IR_OUTPUT_DIR" 2>/dev/null || [[ ! -O $IR_OUTPUT_DIR ]]; then
        IR_OUTPUT_DIR=$(mktemp -d /tmp/ir_evidence.XXXXXXXX) || return 1
    fi
    chmod 700 "$IR_OUTPUT_DIR" || return 1
    IR_DIR_NAME="IR_${node}_$(date +%Y%m%d_%H%M%S)_$$"
    IR_COLLECT_DIR="$IR_OUTPUT_DIR/$IR_DIR_NAME"
    mkdir "$IR_COLLECT_DIR" || return 1
    IR_LOGFILE="$IR_COLLECT_DIR/collection.log"
    IR_TIMINGS="$IR_COLLECT_DIR/collection_timing.tsv"
    printf 'phase\tstep\tstart_s\telapsed_s\tlimit_s\tstatus\texit_code\n' > "$IR_TIMINGS" || return 1
    printf '原始目录 %s\n进度记录 %s\n' "$IR_COLLECT_DIR" "$IR_TIMINGS"
    fk_ir_collect "$IR_COLLECT_DIR" || return 1
    _ir_notice "采集阶段结束：超时或被终止 $IR_TIMEOUTS，主动跳过 $IR_SKIPPED，管道主动截断 $IR_TRUNCATED，其他非零 $IR_OTHER"
    _ir_step evidence_manifest "$IR_LONG" bash -c 'cd "$1" && find . -type f ! -name collection.log ! -name collection_timing.tsv ! -name IR_metadata.txt ! -name evidence_sha256.txt -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > evidence_sha256.txt' ir-manifest "$IR_COLLECT_DIR" || :
    _ir_notice "本次耗时最长的 5 项（秒 / 步骤 / 状态）"
    while read -r elapsed step state; do
        _ir_notice "  $elapsed s  $step  $state"
    done < <(LC_ALL=C sort -k4,4nr "$IR_TIMINGS" | awk -F '\t' '$1=="collect" && $6 !~ /skipped/ && ++n<=5 {print $4,$2,$6}')
    (( IR_TIMING_ERROR == 0 )) || { echo "无法记录进度，请检查磁盘和权限，原始目录已保留。" >&2; return 1; }
    {
        printf '主机名: %s\n开始 UTC: %s\n结束 UTC: %s\n版本: %s\n' "$node" "$started_utc" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$VER"
        printf '模式: %s\n超时或被终止: %s\n主动跳过: %s\n管道主动截断(rc=141): %s\n其他非零: %s\n' "$IR_MODE" "$IR_TIMEOUTS" "$IR_SKIPPED" "$IR_TRUNCATED" "$IR_OTHER"
        printf '时限仅作为采集保护，未命中、缺少工具和管道截断需复核 collection_timing.tsv。\n'
    } > "$IR_COLLECT_DIR/IR_metadata.txt" || return 1
    if ! _ir_archive "$IR_COLLECT_DIR" "$IR_DIR_NAME" "$IR_OUTPUT_DIR"; then
        echo "打包或校验未完成，保留原始文件和中间文件。原始目录 $IR_COLLECT_DIR" >&2
        return 1
    fi
    printf '压缩包 %s.tar.gz\nSHA256 %s.tar.gz.sha256\n' "$IR_COLLECT_DIR" "$IR_COLLECT_DIR"
    if (( IR_TIMEOUTS || IR_EXHAUSTED )); then
        echo "部分采集，压缩包已通过读取校验。请检查 collection_timing.tsv。"
        return 3
    fi
    if (( IR_SKIPPED )); then echo "按快速模式计划跳过 $IR_SKIPPED 项，非全量。"; fi
    if [[ $IR_MODE == quick ]]; then echo "快速模式仅核验指定软件包和最近 3000 条日志的匹配项，请核对 limited 状态。"; fi
    if (( IR_OTHER )); then echo "归档已校验，部分命令非零，需查看 collection_timing.tsv。"; fi
    if (( IR_TRUNCATED )); then echo "归档已校验，有 $IR_TRUNCATED 项管道输出被主动截断，请核对 collection_timing.tsv 中 pipe_closed。"; fi
    return 0
}

# --------------------------------------
#        | 主入口 |
# --------------------------------------

main()
{
    if [ $# -eq 0 ]; then
        help_cn
        exit 0
    fi

    while [ $# -gt 0 ]; do
        case "$1" in
            -v | --version )    logo; printf "\n${_YELLOW}Version: ${_R}${_GREEN}$VER${_R}\n\n"; exit 0 ;;
            -h | --help )       help_cn; exit 0 ;;
            -u | --user-device) fk_baseinfo; exit 0 ;;
            -l | --login )      FILE="$2"; shift; fk_userlogin; exit 0 ;;
            -n | --nomal )      fk_baseinfo; fk_history; fk_userinfo; exit 0 ;;
            -a | --all )        _ir_all "${2:-normal}"; exit $? ;;
            -x | --proc-serv )  fk_procserv; exit 0 ;;
            -p | --port )       fk_portstatus; exit 0 ;;
            -s | --os-status )  fk_devicestatus; exit 0 ;;
            -b | --baseline )   fk_baseinfo; fk_userinfo; fk_crontab; fk_auth_enhanced; exit 0 ;;
            -r | --risk )       dirty_cow; exit 0 ;;
            -k | --rookitcheck) fk_sshlink; fk_backdoor_check; exit 0 ;;
            -d | --backdoor )   fk_backdoor_check; exit 0 ;;
            -e | --auth )       fk_auth_enhanced; exit 0 ;;
            -w | --webshell )   WEBSHELL_PATH="$2"; shift; fk_wsfinder; exit 0 ;;
            -q | --pack )       fk_irpack "${2:-normal}"; exit $? ;;
            * )                 printf "$_ERR 未知选项: $1\n\n"; help_cn; exit 1 ;;
        esac
        shift
    done
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
