#!/bin/bash
###############################################################################
# THREAT HUNTER - Kali Linux/Unix Enterprise Community Edition
# Version: 3.1.0
# Author: Security Operations Framework
# Description: Modular Threat Hunting & Incident Response Framework for Linux
###############################################################################

set -euo pipefail
IFS=$'\n\t'

# =========================== GLOBAL CONFIGURATION ===========================

VERSION="3.1.0"
SCRIPT_NAME=$(basename "$0")
THREAT_HUNTER_DIR="/opt/threat_hunter"
LOG_DIR="${THREAT_HUNTER_DIR}/logs"
REPORT_DIR="${THREAT_HUNTER_DIR}/reports"
BASELINE_DIR="${THREAT_HUNTER_DIR}/baselines"
IOC_DIR="${THREAT_HUNTER_DIR}/iocs"
YARA_RULES_DIR="${THREAT_HUNTER_DIR}/yara_rules"
QUARANTINE_DIR="${THREAT_HUNTER_DIR}/quarantine"
CONFIG_FILE="${THREAT_HUNTER_DIR}/config/hunter.conf"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
HUNT_ID=$(openssl rand -hex 8)
CURRENT_HUNT_LOG="${LOG_DIR}/hunt_${HUNT_ID}_${TIMESTAMP}.log"
FINDINGS_FILE="${REPORT_DIR}/findings_${HUNT_ID}_${TIMESTAMP}.json"
HTML_REPORT="${REPORT_DIR}/report_${HUNT_ID}_${TIMESTAMP}.html"

# Execution Mode: Set READ_ONLY=true by default for operational safety
READ_ONLY=true

# Output Colors
declare -A COLORS=(
    [RED]='\033[0;31m'
    [GREEN]='\033[0;32m'
    [YELLOW]='\033[1;33m'
    [BLUE]='\033[0;34m'
    [MAGENTA]='\033[0;35m'
    [CYAN]='\033[0;36m'
    [WHITE]='\033[1;37m'
    [BOLD]='\033[1m'
    [RESET]='\033[0m'
    [CRITICAL]='\033[41;1;37m'
    [HIGH]='\033[41;1;33m'
    [MEDIUM]='\033[43;1;30m'
    [LOW]='\033[42;1;37m'
)

# Severities
declare -A SEVERITY_LEVELS=(
    [CRITICAL]=5
    [HIGH]=4
    [MEDIUM]=3
    [LOW]=2
    [INFO]=1
)

# Global Counters
TOTAL_CHECKS=0
FINDINGS_CRITICAL=0
FINDINGS_HIGH=0
FINDINGS_MEDIUM=0
FINDINGS_LOW=0
FINDINGS_INFO=0
declare -a FINDINGS_ARRAY=()

# System target paths (Excluding virtual & pseudo filesystems to prevent CPU starvation)
TARGET_PATHS=("/etc" "/usr" "/opt" "/home" "/var" "/tmp")
EXCLUDE_PATH_ARGS=(-not -path "/proc/*" -not -path "/sys/*" -not -path "/dev/*" -not -path "/run/*" -not -path "/snap/*" -not -path "/sys/fs/cgroup/*")

# =========================== UTILITY FUNCTIONS ===========================

log_message() {
    local level="$1"
    local message="$2"
    local color="${COLORS[RESET]}"
    
    case "$level" in
        "CRITICAL") color="${COLORS[CRITICAL]}" ;;
        "HIGH") color="${COLORS[HIGH]}" ;;
        "MEDIUM") color="${COLORS[MEDIUM]}" ;;
        "LOW") color="${COLORS[LOW]}" ;;
        "INFO") color="${COLORS[GREEN]}" ;;
        "WARNING") color="${COLORS[YELLOW]}" ;;
        "ERROR") color="${COLORS[RED]}" ;;
    esac
    
    echo -e "${color}[$(date +'%Y-%m-%d %H:%M:%S')] [${level}] ${message}${COLORS[RESET]}"
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] [${level}] ${message}" >> "$CURRENT_HUNT_LOG"
}

add_finding() {
    local severity="$1"
    local category="$2"
    local description="$3"
    local confidence="$4"
    local mitre_technique="$5"
    local details="$6"
    
    # Increment counters
    case "$severity" in
        "CRITICAL") ((FINDINGS_CRITICAL++)) ;;
        "HIGH") ((FINDINGS_HIGH++)) ;;
        "MEDIUM") ((FINDINGS_MEDIUM++)) ;;
        "LOW") ((FINDINGS_LOW++)) ;;
        "INFO") ((FINDINGS_INFO++)) ;;
    esac
    
    # Escape quotes for JSON formatting
    local sanitized_description
    sanitized_description=$(echo "$description" | sed 's/"/\\"/g')

    # Create JSON finding object
    local finding_json=$(cat <<EOF
{
    "timestamp": "$(date -Iseconds)",
    "severity": "$severity",
    "category": "$category",
    "description": "$sanitized_description",
    "confidence": $confidence,
    "mitre_technique": "$mitre_technique",
    "details": $details,
    "hunt_id": "$HUNT_ID"
}
EOF
)
    
    FINDINGS_ARRAY+=("$finding_json")
    log_message "$severity" "$description"
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${COLORS[RED]}[!] This script must be executed as root${COLORS[RESET]}"
        echo -e "${COLORS[YELLOW]}[*] Usage: sudo $0 $*${COLORS[RESET]}"
        exit 1
    fi
}

check_dependencies() {
    local missing_deps=()
    local required_tools=(
        "ps" "ss" "lsof" "find" "stat" "sha256sum"
        "grep" "awk" "sed" "curl" "wget" "openssl" "bc" "jq"
    )
    
    for tool in "${required_tools[@]}"; do
        if ! command -v "$tool" &> /dev/null; then
            missing_deps+=("$tool")
        fi
    done
    
    if [[ ${#missing_deps[@]} -gt 0 ]]; then
        log_message "WARNING" "Missing required dependencies: ${missing_deps[*]}"
        echo -e "${COLORS[YELLOW]}[*] Installing missing dependencies...${COLORS[RESET]}"
        
        if command -v apt-get &> /dev/null; then
            apt-get update -qq
            apt-get install -y -qq "${missing_deps[@]}" 2>/dev/null || true
        elif command -v yum &> /dev/null; then
            yum install -y -q "${missing_deps[@]}" 2>/dev/null || true
        fi
    fi
}

setup_environment() {
    # Create directory structure
    local dirs=(
        "$THREAT_HUNTER_DIR" "$LOG_DIR" "$REPORT_DIR" 
        "$BASELINE_DIR" "$IOC_DIR" "$YARA_RULES_DIR"
        "$QUARANTINE_DIR" "$(dirname "$CONFIG_FILE")"
    )
    
    for dir in "${dirs[@]}"; do
        mkdir -p "$dir"
    done
    
    # Default configuration setup
    if [[ ! -f "$CONFIG_FILE" ]]; then
        cat > "$CONFIG_FILE" << 'EOF'
# Threat Hunter Configuration
SCAN_INTERVAL=3600
CONTINUOUS_SCAN=false
ALERT_EMAIL=""
SIEM_ENDPOINT=""
MAX_QUARANTINE_SIZE=104857600  # 100MB
ENABLE_AUTO_QUARANTINE=false
READ_ONLY=true
EXCLUDED_PATHS=("/proc" "/sys" "/dev" "/run" "/snap")
THREAT_INTEL_FEEDS=(
    "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
    "https://urlhaus.abuse.ch/downloads/hostfile/"
    "https://threatfox.abuse.ch/export/hostfile/"
)
EOF
    fi
    
    # Load configuration
    source "$CONFIG_FILE"
}

terminate_process() {
    local pid="$1"
    
    if [[ "${READ_ONLY:-true}" == "true" ]]; then
        log_message "WARNING" "[READ-ONLY] Malicious PID candidate identified: $pid (Termination skipped)"
        return 0
    fi
    
    log_message "WARNING" "Attempting graceful process termination (SIGTERM) for PID $pid..."
    kill -TERM "$pid" 2>/dev/null || true
    sleep 2
    
    if kill -0 "$pid" 2>/dev/null; then
        log_message "WARNING" "PID $pid did not exit after SIGTERM. Sending SIGKILL..."
        kill -KILL "$pid" 2>/dev/null || true
    else
        log_message "INFO" "PID $pid successfully terminated."
    fi
}

quarantine_file() {
    local file="$1"
    
    if [[ ! -f "$file" ]]; then
        return 0
    fi

    if [[ "${READ_ONLY:-true}" == "true" ]]; then
        log_message "WARNING" "[READ-ONLY] Quarantine candidate identified: $file (Action skipped)"
        return 0
    fi
    
    local filename
    filename=$(basename "$file")
    local quarantine_path="${QUARANTINE_DIR}/${filename}_${TIMESTAMP}.quarantine"
    local file_hash
    file_hash=$(sha256sum "$file" 2>/dev/null | awk '{print $1}')
    
    # Safe copy preserving permissions & metadata
    cp -a "$file" "$quarantine_path" 2>/dev/null
    chmod 000 "$quarantine_path" 2>/dev/null
    
    # Record quarantine metadata manifest
    cat >> "${QUARANTINE_DIR}/quarantine_manifest.json" << EOF
{"original_path": "$file", "quarantine_path": "$quarantine_path", "sha256": "$file_hash", "timestamp": "$(date -Iseconds)"}
EOF
    
    # Remove original file
    rm -f "$file" 2>/dev/null || true
    log_message "HIGH" "File quarantined safely: $file -> $quarantine_path"
}

# =========================== THREAT HUNTING MODULES ===========================

hunt_malware() {
    log_message "INFO" "🔍 Starting Malware Detection Module..."
    
    # 1. YARA Scanning with Timeouts & Scope Limits
    if command -v yara &> /dev/null && [[ -d "$YARA_RULES_DIR" ]]; then
        log_message "INFO" "Scanning critical paths with YARA rules..."
        
        find "${TARGET_PATHS[@]}" -type f -size -100M \( -perm /111 -o -name "*.exe" -o -name "*.dll" -o -name "*.so" -o -name "*.elf" -o -name "*.sh" -o -name "*.py" -o -name "*.pl" -o -name "*.php" \) \
            "${EXCLUDE_PATH_ARGS[@]}" 2>/dev/null | while read -r file; do
            
            if [[ -r "$file" ]]; then
                local yara_out
                yara_out=$(timeout 10s yara -r "$YARA_RULES_DIR" "$file" 2>/dev/null || true)
                if [[ -n "$yara_out" ]]; then
                    while read -r match; do
                        add_finding "CRITICAL" "malware" \
                            "YARA match detected in file: $(basename "$file")" \
                            0.95 "T1204" \
                            "{\"file\": \"$file\", \"match\": \"$match\"}"
                        
                        if [[ "${ENABLE_AUTO_QUARANTINE:-false}" == "true" ]]; then
                            quarantine_file "$file"
                        fi
                    done <<< "$yara_out"
                fi
            fi
        done
    fi
    
    # 2. Rootkit Inspection (chkrootkit)
    if command -v chkrootkit &> /dev/null; then
        log_message "INFO" "Executing chkrootkit..."
        
        local chkrootkit_output
        chkrootkit_output=$(chkrootkit -q 2>/dev/null || true)
        
        if [[ -n "$chkrootkit_output" ]]; then
            while IFS= read -r line; do
                add_finding "CRITICAL" "malware" \
                    "Possible rootkit detected: $line" \
                    0.90 "T1014" \
                    "{\"tool\": \"chkrootkit\", \"finding\": \"$line\"}"
            done <<< "$chkrootkit_output"
        fi
    fi
    
    # 3. Rootkit Inspection (rkhunter)
    if command -v rkhunter &> /dev/null; then
        log_message "INFO" "Executing rkhunter..."
        
        local rkhunter_output
        rkhunter_output=$(rkhunter --check --skip-keypress --quiet 2>/dev/null | grep -i "warning" || true)
        
        if [[ -n "$rkhunter_output" ]]; then
            while IFS= read -r line; do
                add_finding "HIGH" "malware" \
                    "rkhunter warning: $line" \
                    0.85 "T1014" \
                    "{\"tool\": \"rkhunter\", \"finding\": \"$line\"}"
            done <<< "$rkhunter_output"
        fi
    fi
    
    # 4. Suspicious Process Analysis
    log_message "INFO" "Analyzing active processes..."
    
    ps aux --no-headers 2>/dev/null | while read -r line; do
        local pid
        pid=$(echo "$line" | awk '{print $2}')
        local cpu
        cpu=$(echo "$line" | awk '{print $3}')
        local mem
        mem=$(echo "$line" | awk '{print $4}')
        local cmd
        cmd=$(echo "$line" | awk '{for(i=11;i<=NF;i++) printf "%s ", $i; print ""}')
        
        # High CPU process check without subshell bc bottleneck
        if awk "BEGIN {exit !($cpu > 80.0)}"; then
            add_finding "MEDIUM" "malware" \
                "High CPU process: PID $pid using ${cpu}% CPU" \
                0.6 "T1498" \
                "{\"pid\": \"$pid\", \"cpu\": \"$cpu\", \"command\": \"$cmd\"}"
        fi
        
        # Suspicious process names
        local suspicious_names=("miner" "crypto" "ransom" "backdoor" "rootkit" "reverse_shell" "rat" "trojan")
        for name in "${suspicious_names[@]}"; do
            if echo "$cmd" | grep -qi "$name"; then
                add_finding "HIGH" "malware" \
                    "Suspicious process name detected: $name (PID: $pid)" \
                    0.75 "T1036" \
                    "{\"pid\": \"$pid\", \"suspicious_name\": \"$name\", \"command\": \"$cmd\"}"
                break
            fi
        done
        
        # Processes running from temporary directories
        if echo "$cmd" | grep -qE '(^/tmp/|^/dev/shm/|^/var/tmp/)'; then
            add_finding "HIGH" "malware" \
                "Process running from temporary directory: PID $pid" \
                0.8 "T1036" \
                "{\"pid\": \"$pid\", \"command\": \"$cmd\"}"
            
            if [[ "${ENABLE_AUTO_QUARANTINE:-false}" == "true" ]]; then
                local exe_path
                exe_path=$(echo "$cmd" | awk '{print $1}')
                quarantine_file "$exe_path"
                terminate_process "$pid"
            fi
        fi
    done
    
    # 5. Targeted Known Malware Hashes Inspection
    log_message "INFO" "Checking executable file hashes against threat intelligence..."
    
    if [[ -f "${IOC_DIR}/malware_hashes.txt" ]]; then
        find "${TARGET_PATHS[@]}" -type f -size -50M \( -perm /111 -o -name "*.elf" -o -name "*.exe" -o -name "*.so" -o -name "*.sh" -o -name "*.py" -o -name "*.pl" -o -name "*.php" \) \
            "${EXCLUDE_PATH_ARGS[@]}" 2>/dev/null | while read -r file; do
            if [[ -r "$file" ]]; then
                local file_hash
                file_hash=$(sha256sum "$file" 2>/dev/null | awk '{print $1}')
                
                if grep -q "^$file_hash$" "${IOC_DIR}/malware_hashes.txt" 2>/dev/null; then
                    add_finding "CRITICAL" "malware" \
                        "Known malware hash detected: $(basename "$file")" \
                        0.98 "T1204" \
                        "{\"file\": \"$file\", \"sha256\": \"$file_hash\"}"
                    
                    if [[ "${ENABLE_AUTO_QUARANTINE:-false}" == "true" ]]; then
                        quarantine_file "$file"
                    fi
                fi
            fi
        done
    fi
    
    ((TOTAL_CHECKS+=5))
    log_message "INFO" "✅ Malware Detection Module completed."
}

hunt_persistence() {
    log_message "INFO" "🔍 Starting Persistence Detection Module..."
    
    # 1. Crontab Audit
    log_message "INFO" "Auditing cron jobs..."
    
    local cron_files=(
        "/etc/crontab"
        "/etc/cron.d/*"
        "/etc/cron.daily/*"
        "/etc/cron.hourly/*"
        "/etc/cron.monthly/*"
        "/etc/cron.weekly/*"
        "/var/spool/cron/crontabs/*"
        "/var/spool/cron/*"
    )
    
    for cron_pattern in "${cron_files[@]}"; do
        for cron_file in $cron_pattern; do
            if [[ -f "$cron_file" && -r "$cron_file" ]]; then
                while IFS= read -r line; do
                    [[ "$line" =~ ^[[:space:]]*# ]] && continue
                    [[ -z "$line" ]] && continue
                    
                    local suspicious_patterns=(
                        'wget.*\|.*sh'
                        'curl.*\|.*bash'
                        'nc -e'
                        'netcat.*-e'
                        'python.*-c.*base64'
                        'perl.*-e.*base64'
                        '/tmp/'
                        '/dev/shm/'
                    )
                    
                    for pattern in "${suspicious_patterns[@]}"; do
                        if echo "$line" | grep -qiE "$pattern"; then
                            add_finding "HIGH" "persistence" \
                                "Suspicious cron job in $cron_file: $line" \
                                0.85 "T1053" \
                                "{\"file\": \"$cron_file\", \"command\": \"$line\", \"pattern\": \"$pattern\"}"
                            break
                        fi
                    done
                done < "$cron_file"
            fi
        done
    done
    
    # 2. Systemd Service Audit
    log_message "INFO" "Auditing systemd services..."
    
    if command -v systemctl &> /dev/null; then
        systemctl list-units --type=service --all --no-pager 2>/dev/null | while read -r line; do
            local suspicious_services=("backdoor" "shell" "reverse" "rat" "trojan" "miner")
            for service in "${suspicious_services[@]}"; do
                if echo "$line" | grep -qi "$service"; then
                    add_finding "HIGH" "persistence" \
                        "Suspicious systemd service: $line" \
                        0.7 "T1543" \
                        "{\"service\": \"$line\", \"suspicious_name\": \"$service\"}"
                    break
                fi
            done
        done
    fi
    
    # 3. Autostart File Audit
    log_message "INFO" "Auditing autostart configurations..."
    
    local autostart_files=(
        "/etc/rc.local"
        "/etc/init.d/*"
        "/etc/profile"
        "/etc/bash.bashrc"
        "/etc/environment"
    )
    
    while IFS=: read -r user _ uid _ _ home _; do
        if [[ $uid -ge 1000 ]] && [[ -d "$home" ]]; then
            autostart_files+=(
                "$home/.bashrc"
                "$home/.bash_profile"
                "$home/.profile"
                "$home/.config/autostart/*"
                "$home/.ssh/authorized_keys"
            )
        fi
    done < /etc/passwd
    
    for file_pattern in "${autostart_files[@]}"; do
        for file in $file_pattern; do
            if [[ -f "$file" && -r "$file" ]]; then
                if grep -qiE '(nc|netcat|reverse|backconnect|bind_shell|exec.*eval)' "$file" 2>/dev/null; then
                    add_finding "CRITICAL" "persistence" \
                        "Suspicious commands in autostart file: $file" \
                        0.9 "T1547" \
                        "{\"file\": \"$file\"}"
                fi
                
                local perms
                perms=$(stat -c "%a" "$file" 2>/dev/null || echo "000")
                if [[ "$perms" -gt 644 ]]; then
                    add_finding "MEDIUM" "persistence" \
                        "Excessive permissions on autostart file $file: $perms" \
                        0.5 "T1547" \
                        "{\"file\": \"$file\", \"permissions\": \"$perms\"}"
                fi
            fi
        done
    done
    
    # 4. SSH Authorized Keys Audit
    log_message "INFO" "Checking SSH authorized_keys..."
    
    while IFS=: read -r user _ uid _ _ home _; do
        if [[ $uid -ge 1000 ]] && [[ -d "$home" ]]; then
            local auth_keys="$home/.ssh/authorized_keys"
            if [[ -f "$auth_keys" ]]; then
                local key_count
                key_count=$(wc -l < "$auth_keys")
                
                if [[ "$key_count" -gt 3 ]]; then
                    add_finding "LOW" "persistence" \
                        "Unusual number of SSH keys ($key_count) for user $user" \
                        0.3 "T1098" \
                        "{\"user\": \"$user\", \"key_count\": \"$key_count\", \"file\": \"$auth_keys\"}"
                fi
            fi
        fi
    done < /etc/passwd
    
    # 5. Loaded Kernel Modules Audit
    log_message "INFO" "Auditing kernel modules..."
    
    if [[ -f /proc/modules ]]; then
        local suspicious_modules=("rootkit" "hide" "suterusu" "diamorphine" "khook")
        while IFS= read -r line; do
            local module_name
            module_name=$(echo "$line" | awk '{print $1}')
            for suspicious in "${suspicious_modules[@]}"; do
                if echo "$module_name" | grep -qi "$suspicious"; then
                    add_finding "CRITICAL" "persistence" \
                        "Suspicious kernel module loaded: $module_name" \
                        0.95 "T1547.006" \
                        "{\"module\": \"$module_name\"}"
                fi
            done
        done < /proc/modules
    fi
    
    ((TOTAL_CHECKS+=5))
    log_message "INFO" "✅ Persistence Detection Module completed."
}

hunt_network() {
    log_message "INFO" "🔍 Starting Network Analysis Module..."
    
    # 1. Active Network Connections Analysis (using ss)
    log_message "INFO" "Analyzing active network connections..."
    
    if command -v ss &> /dev/null; then
        ss -tunap 2>/dev/null | while read -r line; do
            [[ "$line" =~ ^Netid ]] && continue
            
            local remote_addr
            remote_addr=$(echo "$line" | awk '{print $5}' | cut -d: -f1)
            local remote_port
            remote_port=$(echo "$line" | awk '{print $5}' | cut -d: -f2)
            local process
            process=$(echo "$line" | grep -oP 'users:\(\(".*",pid=\K[0-9]+' || echo "Unknown")
            
            # Check malicious IP feed
            if [[ -f "${IOC_DIR}/malicious_ips.txt" && -n "$remote_addr" ]]; then
                if grep -q "^$remote_addr$" "${IOC_DIR}/malicious_ips.txt" 2>/dev/null; then
                    add_finding "CRITICAL" "network" \
                        "Connection to known malicious IP: $remote_addr:$remote_port" \
                        0.95 "T1071" \
                        "{\"remote_ip\": \"$remote_addr\", \"remote_port\": \"$remote_port\", \"pid\": \"$process\"}"
                    
                    # Block IP if remediation enabled
                    if command -v iptables &> /dev/null; then
                        if [[ "${READ_ONLY:-true}" == "false" ]]; then
                            iptables -A OUTPUT -d "$remote_addr" -j DROP 2>/dev/null || true
                            log_message "HIGH" "Malicious IP $remote_addr blocked via iptables."
                        else
                            log_message "WARNING" "[READ-ONLY] Malicious IP $remote_addr detected (iptables block skipped)"
                        fi
                    fi
                fi
            fi
            
            # Known C2 Ports Check with False Positive Filter (Excluding 8443 if legit infrastructure tool)
            local c2_ports=(4444 1337 31337 6666 6667 6697 8080 8888 9000)
            for c2_port in "${c2_ports[@]}"; do
                if [[ "$remote_port" == "$c2_port" ]]; then
                    add_finding "HIGH" "network" \
                        "Connection on potential C2 port: $remote_port" \
                        0.7 "T1571" \
                        "{\"remote_ip\": \"$remote_addr\", \"port\": \"$remote_port\", \"pid\": \"$process\"}"
                    break
                fi
            done
        done
    fi
    
    # 2. Listening Ports Analysis & False Positive Filtering
    log_message "INFO" "Auditing listening ports..."
    
    local listening_output=""
    if command -v ss &> /dev/null; then
        listening_output=$(ss -tulpn 2>/dev/null | grep -i "LISTEN" || true)
    elif command -v netstat &> /dev/null; then
        listening_output=$(netstat -tulpn 2>/dev/null | grep -i "LISTEN" || true)
    fi

    if [[ -n "$listening_output" ]]; then
        while read -r line; do
            local listen_addr
            listen_addr=$(echo "$line" | awk '{print $4}')
            local process
            process=$(echo "$line" | awk '{print $NF}')
            
            # Analyze 0.0.0.0 bindings with framework FP filters
            if echo "$listen_addr" | grep -q "0.0.0.0"; then
                # False positive filter for Python web app frameworks (Flask, Django, FastAPI, Gunicorn, Uvicorn)
                if echo "$process" | grep -qi "python"; then
                    if echo "$line" | grep -qiE "(flask|django|fastapi|gunicorn|uvicorn|jupyter|ansible)"; then
                        continue
                    fi
                fi
                
                # False positive filter for port 8443 (Proxmox, VMware, K8s, Tomcat)
                if echo "$listen_addr" | grep -q ":8443"; then
                    if echo "$process" | grep -qiE "(proxmox|pve|vmware|tomcat|kube|k3s|docker|minikube)"; then
                        continue
                    fi
                fi

                local suspicious_services=("nc" "netcat" "perl" "ruby" "php" "node")
                for service in "${suspicious_services[@]}"; do
                    if echo "$process" | grep -qi "$service"; then
                        local port
                        port=$(echo "$listen_addr" | rev | cut -d: -f1 | rev)
                        add_finding "HIGH" "network" \
                            "Suspicious service listening on 0.0.0.0:$port: $process" \
                            0.75 "T1571" \
                            "{\"address\": \"$listen_addr\", \"process\": \"$process\"}"
                        break
                    fi
                done
            fi
        done <<< "$listening_output"
    fi
    
    # 3. Port Scanning Activity Detection
    log_message "INFO" "Detecting potential port scanning activity..."
    
    if command -v tcpdump &> /dev/null; then
        local scan_count
        scan_count=$(timeout 15 tcpdump -i any -nn -c 500 'tcp[tcpflags] & (tcp-syn) != 0 and tcp[tcpflags] & (tcp-ack) == 0' 2>/dev/null | \
            awk '{print $3}' | cut -d. -f1-4 | sort | uniq -c | sort -rn | head -5 || true)
        
        if [[ -n "$scan_count" ]]; then
            while IFS= read -r line; do
                local count
                count=$(echo "$line" | awk '{print $1}')
                local ip
                ip=$(echo "$line" | awk '{print $2}')
                
                if [[ -n "$count" ]] && [[ "$count" -gt 50 ]]; then
                    add_finding "HIGH" "network" \
                        "Possible port scan detected from $ip ($count SYN packets)" \
                        0.8 "T1046" \
                        "{\"source_ip\": \"$ip\", \"packet_count\": \"$count\"}"
                fi
            done <<< "$scan_count"
        fi
    fi
    
    # 4. DNS Traffic & Resolver Audit with RFC 1918 & Loopback Exclusion
    log_message "INFO" "Analyzing DNS configuration..."
    
    if [[ -f /etc/resolv.conf ]]; then
        local dns_servers
        dns_servers=$(grep nameserver /etc/resolv.conf | awk '{print $2}' || true)
        
        for dns in $dns_servers; do
            # Exclude standard public DNS, local loopback resolvers, and private RFC 1918 IP ranges
            if [[ "$dns" =~ ^(127\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|9\.9\.9\.9) ]]; then
                continue
            fi
            
            add_finding "MEDIUM" "network" \
                "Unrecognized external DNS server configured: $dns" \
                0.5 "T1583.002" \
                "{\"dns_server\": \"$dns\"}"
        done
    fi
    
    # 5. Hosts File Tampering Check
    log_message "INFO" "Auditing /etc/hosts file..."
    
    if [[ -f /etc/hosts ]]; then
        while IFS= read -r line; do
            [[ "$line" =~ ^[[:space:]]*# ]] && continue
            [[ -z "$line" ]] && continue
            
            local ip
            ip=$(echo "$line" | awk '{print $1}')
            local hostname
            hostname=$(echo "$line" | awk '{print $2}')
            
            local critical_hosts=("google.com" "facebook.com" "microsoft.com" "apple.com" "amazon.com")
            for critical in "${critical_hosts[@]}"; do
                if echo "$hostname" | grep -qi "$critical"; then
                    if [[ "$ip" != "127.0.0.1" ]] && [[ "$ip" != "::1" ]]; then
                        add_finding "HIGH" "network" \
                            "Suspicious /etc/hosts redirect entry: $ip $hostname" \
                            0.8 "T1565" \
                            "{\"ip\": \"$ip\", \"hostname\": \"$hostname\"}"
                    fi
                fi
            done
        done < /etc/hosts
    fi
    
    ((TOTAL_CHECKS+=5))
    log_message "INFO" "✅ Network Analysis Module completed."
}

hunt_anomalies() {
    log_message "INFO" "🔍 Starting Anomaly Detection Module..."
    
    # 1. System Load Average Check
    local load_avg
    load_avg=$(uptime | awk -F'load average:' '{print $2}' | awk '{print $1}' | tr -d ',')
    local cpu_count
    cpu_count=$(nproc)
    
    if awk "BEGIN {exit !($load_avg > ($cpu_count * 2.5))}"; then
        add_finding "HIGH" "anomaly" \
            "System load critically high: $load_avg (CPUs: $cpu_count)" \
            0.7 "T1499" \
            "{\"load_average\": \"$load_avg\", \"cpu_count\": \"$cpu_count\"}"
    fi
    
    # 2. Memory Utilization Audit
    local mem_usage
    mem_usage=$(free | grep Mem | awk '{print ($3/$2) * 100.0}')
    
    if awk "BEGIN {exit !($mem_usage > 92.0)}"; then
        add_finding "MEDIUM" "anomaly" \
            "Memory usage critically high: ${mem_usage}%" \
            0.6 "T1499" \
            "{\"memory_usage\": \"$mem_usage\"}"
    fi
    
    # 3. Disk Consumption Audit
    df -h 2>/dev/null | grep -vE '^Filesystem|tmpfs|cdrom|overlay' | while read -r line; do
        local usage
        usage=$(echo "$line" | awk '{print $5}' | tr -d '%')
        local mount
        mount=$(echo "$line" | awk '{print $6}')
        
        if [[ -n "$usage" ]] && [[ "$usage" -gt 95 ]]; then
            add_finding "HIGH" "anomaly" \
                "Disk usage critical on $mount: ${usage}%" \
                0.6 "T1485" \
                "{\"mount\": \"$mount\", \"usage\": \"$usage\"}"
        fi
    done
    
    # 4. Active Logged-in Users Audit
    local logged_users
    logged_users=$(who | wc -l)
    
    if [[ "$logged_users" -gt 10 ]]; then
        add_finding "LOW" "anomaly" \
            "Unusual number of logged in users: $logged_users" \
            0.4 "T1078" \
            "{\"user_count\": \"$logged_users\"}"
    fi
    
    # 5. Zombie Process Audit
    local zombie_count
    zombie_count=$(ps aux | grep -c "[d]efunct" || echo 0)
    
    if [[ "$zombie_count" -gt 5 ]]; then
        add_finding "LOW" "anomaly" \
            "High number of zombie processes: $zombie_count" \
            0.3 "T1499" \
            "{\"zombie_count\": \"$zombie_count\"}"
    fi
    
    # 6. Authentication Log Audit
    log_message "INFO" "Auditing authentication logs..."
    
    local auth_logs=("/var/log/auth.log" "/var/log/secure" "/var/log/messages")
    for auth_log in "${auth_logs[@]}"; do
        if [[ -f "$auth_log" ]]; then
            local failed_logins
            failed_logins=$(grep -c "Failed password" "$auth_log" 2>/dev/null || echo 0)
            
            if [[ "$failed_logins" -gt 100 ]]; then
                add_finding "HIGH" "anomaly" \
                    "High number of failed login attempts ($failed_logins) in $auth_log" \
                    0.7 "T1110" \
                    "{\"failed_attempts\": \"$failed_logins\", \"log_file\": \"$auth_log\"}"
            fi
        fi
    done
    
    # 7. System Binary Integrity Baseline Audit
    log_message "INFO" "Auditing system binary integrity against baseline..."
    
    local critical_bins=("/bin/ls" "/bin/ps" "/bin/ss" "/usr/bin/ssh" "/usr/bin/sudo")
    local baseline_file="${BASELINE_DIR}/binaries_baseline.txt"
    
    if [[ -f "$baseline_file" ]]; then
        for binary in "${critical_bins[@]}"; do
            if [[ -f "$binary" ]]; then
                local current_hash
                current_hash=$(sha256sum "$binary" | awk '{print $1}')
                local baseline_hash
                baseline_hash=$(grep "^$binary:" "$baseline_file" | cut -d: -f2 || true)
                
                if [[ -n "$baseline_hash" ]] && [[ "$current_hash" != "$baseline_hash" ]]; then
                    add_finding "CRITICAL" "anomaly" \
                        "Critical binary modified: $(basename "$binary")" \
                        0.95 "T1565" \
                        "{\"binary\": \"$binary\", \"original_hash\": \"$baseline_hash\", \"current_hash\": \"$current_hash\"}"
                fi
            fi
        done
    fi
    
    ((TOTAL_CHECKS+=7))
    log_message "INFO" "✅ Anomaly Detection Module completed."
}

hunt_lateral_movement() {
    log_message "INFO" "🔍 Starting Lateral Movement Detection Module..."
    
    # 1. SSH Authentication Audit
    if [[ -f /var/log/auth.log ]]; then
        grep "sshd.*Accepted" /var/log/auth.log 2>/dev/null | while read -r line; do
            local ip
            ip=$(echo "$line" | awk '{print $11}' || true)
            local user
            user=$(echo "$line" | awk '{print $9}' || true)
            
            if [[ -n "$ip" ]] && [[ -f "${IOC_DIR}/suspicious_ips.txt" ]]; then
                if grep -q "^$ip$" "${IOC_DIR}/suspicious_ips.txt" 2>/dev/null; then
                    add_finding "HIGH" "lateral_movement" \
                        "SSH login from suspicious IP: $ip (user: $user)" \
                        0.8 "T1021.004" \
                        "{\"ip\": \"$ip\", \"user\": \"$user\"}"
                fi
            fi
        done
    fi
    
    # 2. Active SSH Session Volume Audit
    if command -v ss &> /dev/null; then
        local established_ssh
        established_ssh=$(ss -tnp 2>/dev/null | grep ":22 " | grep -c "ESTAB" || echo 0)
        
        if [[ "$established_ssh" -gt 10 ]]; then
            add_finding "MEDIUM" "lateral_movement" \
                "High number of concurrent SSH connections: $established_ssh" \
                0.5 "T1021.004" \
                "{\"connection_count\": \"$established_ssh\"}"
        fi
    fi
    
    # 3. Remote Execution Tools Audit
    ps aux 2>/dev/null | grep -iE "(psexec|winexe|smbexec|dcomexec)" | grep -v "grep" | while read -r line; do
        local pid
        pid=$(echo "$line" | awk '{print $2}')
        add_finding "CRITICAL" "lateral_movement" \
            "Remote execution tool detected: PID $pid" \
            0.95 "T1021.002" \
            "{\"pid\": \"$pid\", \"command\": \"$line\"}"
    done
    
    ((TOTAL_CHECKS+=3))
    log_message "INFO" "✅ Lateral Movement Detection Module completed."
}

hunt_privilege_escalation() {
    log_message "INFO" "🔍 Starting Privilege Escalation Detection Module..."
    
    # 1. SUID/SGID Binary Audit
    log_message "INFO" "Auditing SUID/SGID binaries..."
    
    find "${TARGET_PATHS[@]}" -type f \( -perm -4000 -o -perm -2000 \) "${EXCLUDE_PATH_ARGS[@]}" 2>/dev/null | while read -r file; do
        local known_suid_bins=(
            "/bin/su" "/bin/sudo" "/usr/bin/sudo" "/usr/bin/passwd"
            "/usr/bin/chsh" "/usr/bin/chfn" "/usr/bin/gpasswd"
            "/usr/bin/newgrp" "/bin/ping" "/usr/sbin/exim4"
        )
        
        local is_known=false
        for known in "${known_suid_bins[@]}"; do
            if [[ "$file" == "$known" ]]; then
                is_known=true
                break
            fi
        done
        
        if [[ "$is_known" == false ]]; then
            local perms
            perms=$(stat -c "%a" "$file" 2>/dev/null || echo "000")
            
            add_finding "HIGH" "privilege_escalation" \
                "Unknown SUID/SGID binary: $file ($perms)" \
                0.8 "T1548.001" \
                "{\"file\": \"$file\", \"permissions\": \"$perms\"}"
        fi
    done
    
    # 2. Dangerous File Capabilities Audit
    if command -v getcap &> /dev/null; then
        getcap -r / 2>/dev/null | while read -r line; do
            local file
            file=$(echo "$line" | cut -d' ' -f1)
            local caps
            caps=$(echo "$line" | cut -d' ' -f2-)
            
            if echo "$caps" | grep -qiE "(cap_sys_admin|cap_sys_ptrace|cap_dac_override|cap_setuid)"; then
                add_finding "HIGH" "privilege_escalation" \
                    "Dangerous capability set on: $file" \
                    0.85 "T1548" \
                    "{\"file\": \"$file\", \"capabilities\": \"$caps\"}"
            fi
        done
    fi
    
    # 3. Sudoers Configuration Audit
    log_message "INFO" "Auditing sudoers configuration..."
    
    if [[ -f /etc/sudoers ]]; then
        grep -v "^#" /etc/sudoers 2>/dev/null | grep "NOPASSWD" | while read -r line; do
            add_finding "MEDIUM" "privilege_escalation" \
                "NOPASSWD sudo entry found: $line" \
                0.6 "T1548.003" \
                "{\"sudoers_entry\": \"$line\"}"
        done
    fi
    
    # 4. World-Writable Files Audit in System Paths
    local critical_dirs=("/etc" "/bin" "/sbin" "/usr/bin" "/usr/sbin" "/lib" "/lib64")
    for dir in "${critical_dirs[@]}"; do
        if [[ -d "$dir" ]]; then
            find "$dir" -type f -perm -002 2>/dev/null | while read -r file; do
                add_finding "HIGH" "privilege_escalation" \
                    "World-writable file in critical directory: $file" \
                    0.8 "T1548" \
                    "{\"file\": \"$file\", \"directory\": \"$dir\"}"
            done
        fi
    done
    
    ((TOTAL_CHECKS+=4))
    log_message "INFO" "✅ Privilege Escalation Detection Module completed."
}

# =========================== HELPER & MANAGEMENT FUNCTIONS ===========================

create_baseline() {
    log_message "INFO" "Creating system baseline..."
    
    local critical_bins=(
        "/bin/ls" "/bin/ps" "/bin/ss"
        "/usr/bin/ssh" "/usr/bin/sudo" "/usr/bin/find"
        "/usr/bin/grep" "/usr/bin/awk" "/usr/bin/sed"
        "/usr/bin/whoami" "/usr/bin/id" "/usr/bin/w"
        "/usr/sbin/sshd" "/usr/sbin/cron"
    )
    
    local baseline_file="${BASELINE_DIR}/binaries_baseline.txt"
    > "$baseline_file"
    
    for binary in "${critical_bins[@]}"; do
        if [[ -f "$binary" ]]; then
            local hash
            hash=$(sha256sum "$binary" | awk '{print $1}')
            echo "$binary:$hash" >> "$baseline_file"
        fi
    done
    
    if command -v systemctl &> /dev/null; then
        systemctl list-units --type=service --state=running --no-pager > "${BASELINE_DIR}/services_baseline.txt" 2>/dev/null || true
    fi
    
    if command -v ss &> /dev/null; then
        ss -tulpn > "${BASELINE_DIR}/ports_baseline.txt" 2>/dev/null || true
    fi
    
    getent passwd > "${BASELINE_DIR}/users_baseline.txt"
    getent group > "${BASELINE_DIR}/groups_baseline.txt"
    
    log_message "INFO" "✅ Baseline successfully created in $BASELINE_DIR"
}

download_threat_intel() {
    log_message "INFO" "Updating Threat Intelligence feeds..."
    
    if [[ -f "${IOC_DIR}/malicious_ips.txt" ]]; then
        mv "${IOC_DIR}/malicious_ips.txt" "${IOC_DIR}/malicious_ips.txt.old" 2>/dev/null || true
    fi
    
    for feed in "${THREAT_INTEL_FEEDS[@]}"; do
        log_message "INFO" "Fetching feed: $feed"
        curl -s --connect-timeout 5 --max-time 15 "$feed" 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | \
            awk '{print $1}' >> "${IOC_DIR}/malicious_ips.txt" 2>/dev/null || true
    done
    
    if [[ ! -f "${IOC_DIR}/malware_hashes.txt" ]]; then
        cat > "${IOC_DIR}/malware_hashes.txt" << 'EOF'
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
d41d8cd98f00b204e9800998ecf8427e
098f6bcd4621d373cade4e832627b4f6
5d41402abc4b2a76b9719d911017c592
7d793037a0760186574b0282f2f435e7
EOF
    fi
    
    if [[ -f "${IOC_DIR}/malicious_ips.txt" ]]; then
        sort -u "${IOC_DIR}/malicious_ips.txt" -o "${IOC_DIR}/malicious_ips.txt" 2>/dev/null || true
        log_message "INFO" "✅ Threat Intelligence updated ($(wc -l < ${IOC_DIR}/malicious_ips.txt 2>/dev/null || echo 0) malicious IPs cached)"
    fi
}

generate_report() {
    log_message "INFO" "Generating inspection reports..."
    
    # Write JSON report
    cat > "$FINDINGS_FILE" << EOF
{
    "hunt_id": "$HUNT_ID",
    "timestamp": "$(date -Iseconds)",
    "hostname": "$(hostname)",
    "summary": {
        "total_checks": $TOTAL_CHECKS,
        "critical": $FINDINGS_CRITICAL,
        "high": $FINDINGS_HIGH,
        "medium": $FINDINGS_MEDIUM,
        "low": $FINDINGS_LOW,
        "info": $FINDINGS_INFO
    },
    "findings": [
$(IFS=','; echo "${FINDINGS_ARRAY[*]}")
    ]
}
EOF
    
    # Write HTML template report
    cat > "$HTML_REPORT" << 'HTMLEOF'
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Threat Hunting Report</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 20px; background: #121212; color: #e0e0e0; }
        .header { text-align: center; padding: 25px; background: #1e1e24; border-radius: 8px; border-bottom: 3px solid #007acc; }
        .critical { background: #d32f2f; color: white; padding: 3px 8px; border-radius: 3px; font-weight: bold; }
        .high { background: #f57c00; color: white; padding: 3px 8px; border-radius: 3px; font-weight: bold; }
        .medium { background: #fbc02d; color: black; padding: 3px 8px; border-radius: 3px; font-weight: bold; }
        .low { background: #388e3c; color: white; padding: 3px 8px; border-radius: 3px; font-weight: bold; }
        .finding { margin: 12px 0; padding: 14px; background: #1e1e24; border-left: 5px solid #007acc; border-radius: 4px; }
        table { border-collapse: collapse; width: 100%; margin-top: 15px; }
        th, td { border: 1px solid #333; padding: 10px; text-align: left; }
        th { background: #007acc; color: white; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 Threat Hunting Report</h1>
        <p>Generated: CURRENT_DATE</p>
        <p>Hunt ID: HUNT_ID | Hostname: HOSTNAME</p>
    </div>
    <div id="content">
        <h2>Summary</h2>
        <table>
            <tr><th>Severity</th><th>Count</th></tr>
            <tr><td><span class="critical">CRITICAL</span></td><td>CRITICAL_COUNT</td></tr>
            <tr><td><span class="high">HIGH</span></td><td>HIGH_COUNT</td></tr>
            <tr><td><span class="medium">MEDIUM</span></td><td>MEDIUM_COUNT</td></tr>
            <tr><td><span class="low">LOW</span></td><td>LOW_COUNT</td></tr>
        </table>
        <h2>Findings</h2>
        FINDINGS_CONTENT
    </div>
</body>
</html>
HTMLEOF
    
    # Render HTML findings block cleanly
    local findings_html=""
    for finding in "${FINDINGS_ARRAY[@]}"; do
        local sev
        sev=$(echo "$finding" | jq -r '.severity' 2>/dev/null || echo "UNKNOWN")
        local desc
        desc=$(echo "$finding" | jq -r '.description' 2>/dev/null || echo "$finding")
        local cat
        cat=$(echo "$finding" | jq -r '.category' 2>/dev/null || echo "")
        local mitre
        mitre=$(echo "$finding" | jq -r '.mitre_technique' 2>/dev/null || echo "")
        
        # HTML entity escape description
        desc=$(echo "$desc" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
        
        findings_html+="<div class='finding'><span class='${sev,,}'>[$sev]</span> "
        findings_html+="<strong>$cat</strong> - $desc"
        [[ -n "$mitre" ]] && findings_html+=" <em>($mitre)</em>"
        findings_html+="</div>\n"
    done
    
    # Safe Python inline template replacement (prevents sed delimiter & character breakage)
    if command -v python3 &> /dev/null; then
        python3 -c '
import sys
html_path = sys.argv[1]
with open(html_path, "r", encoding="utf-8") as f:
    content = f.read()

replacements = {
    "CURRENT_DATE": sys.argv[2],
    "HUNT_ID": sys.argv[3],
    "HOSTNAME": sys.argv[4],
    "CRITICAL_COUNT": sys.argv[5],
    "HIGH_COUNT": sys.argv[6],
    "MEDIUM_COUNT": sys.argv[7],
    "LOW_COUNT": sys.argv[8],
    "FINDINGS_CONTENT": sys.argv[9]
}

for key, val in replacements.items():
    content = content.replace(key, val)

with open(html_path, "w", encoding="utf-8") as f:
    f.write(content)
' "$HTML_REPORT" "$(date)" "$HUNT_ID" "$(hostname)" "$FINDINGS_CRITICAL" "$FINDINGS_HIGH" "$FINDINGS_MEDIUM" "$FINDINGS_LOW" "$findings_html"
    fi
    
    log_message "INFO" "✅ Reports successfully generated:"
    log_message "INFO" "   - JSON: $FINDINGS_FILE"
    log_message "INFO" "   - HTML: $HTML_REPORT"
}

display_banner() {
    clear
    cat << "EOF"
╔══════════════════════════════════════════════════════════════╗
║     ████████╗██╗  ██╗██████╗ ███████╗ █████╗ ████████╗     ║
║     ╚══██╔══╝██║  ██║██╔══██╗██╔════╝██╔══██╗╚══██╔══╝     ║
║        ██║   ███████║██████╔╝█████╗  ███████║   ██║        ║
║        ██║   ██╔══██║██╔══██╗██╔══╝  ██╔══██║   ██║        ║
║        ██║   ██║  ██║██║  ██║███████╗██║  ██║   ██║        ║
║        ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝   ╚═╝        ║
║                                                              ║
║     ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗     ║
║     ██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗    ║
║     ███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝    ║
║     ██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗    ║
║     ██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║    ║
║     ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝    ║
║                                                              ║
║                 Linux Enterprise Edition                     ║
║                        vVERSION                               ║
╚══════════════════════════════════════════════════════════════╝
EOF
    echo ""
}

show_menu() {
    echo -e "${COLORS[BOLD]}Select an option:${COLORS[RESET]}"
    echo ""
    echo -e "  ${COLORS[CYAN]}1${COLORS[RESET]} - 🔍 Run Full Threat Hunt"
    echo -e "  ${COLORS[CYAN]}2${COLORS[RESET]} - 🔄 Continuous Monitoring Mode"
    echo -e "  ${COLORS[CYAN]}3${COLORS[RESET]} - 🦠 Malware Analysis Only"
    echo -e "  ${COLORS[CYAN]}4${COLORS[RESET]} - 🌐 Network Analysis Only"
    echo -e "  ${COLORS[CYAN]}5${COLORS[RESET]} - 🔑 Persistence Analysis Only"
    echo -e "  ${COLORS[CYAN]}6${COLORS[RESET]} - 📊 Generate System Baseline"
    echo -e "  ${COLORS[CYAN]}7${COLORS[RESET]} - 📥 Update Threat Intelligence"
    echo -e "  ${COLORS[CYAN]}8${COLORS[RESET]} - 📈 Generate Reports"
    echo -e "  ${COLORS[CYAN]}9${COLORS[RESET]} - 🧹 Clean & Exit"
    echo ""
    echo -n -e "${COLORS[GREEN]}Select option [1-9]: ${COLORS[RESET]}"
}

# =========================== MAIN EXECUTION ===========================

main() {
    # Process CLI flags
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --remediate)
                READ_ONLY=false
                shift
                ;;
            --force)
                READ_ONLY=false
                ENABLE_AUTO_QUARANTINE=true
                shift
                ;;
            *)
                shift
                ;;
        esac
    done

    display_banner
    
    check_root
    check_dependencies
    setup_environment
    
    if [[ "$READ_ONLY" == "true" ]]; then
        log_message "INFO" "🛡️ Running in Read-Only Mode (System modifications disabled)."
    else
        log_message "WARNING" "⚠️ Running in Remediation Mode (System modifications ENABLED)."
    fi

    # Interactive menu loop
    while true; do
        show_menu
        read -r choice
        
        case $choice in
            1)
                log_message "INFO" "Starting Full Threat Hunt (ID: $HUNT_ID)"
                
                download_threat_intel
                hunt_malware
                hunt_persistence
                hunt_network
                hunt_lateral_movement
                hunt_privilege_escalation
                hunt_anomalies
                generate_report
                
                echo ""
                echo -e "${COLORS[BOLD]}════════════════════════════════════════${COLORS[RESET]}"
                echo -e "${COLORS[BOLD]}  THREAT HUNT SUMMARY${COLORS[RESET]}"
                echo -e "${COLORS[BOLD]}════════════════════════════════════════${COLORS[RESET]}"
                echo -e "${COLORS[CRITICAL]}  CRITICAL: $FINDINGS_CRITICAL${COLORS[RESET]}"
                echo -e "${COLORS[HIGH]}  HIGH:     $FINDINGS_HIGH${COLORS[RESET]}"
                echo -e "${COLORS[MEDIUM]}  MEDIUM:   $FINDINGS_MEDIUM${COLORS[RESET]}"
                echo -e "${COLORS[LOW]}  LOW:      $FINDINGS_LOW${COLORS[RESET]}"
                echo -e "${COLORS[GREEN]}  INFO:     $FINDINGS_INFO${COLORS[RESET]}"
                echo -e "${COLORS[BOLD]}════════════════════════════════════════${COLORS[RESET]}"
                echo -e "Total Checks Executed: $TOTAL_CHECKS"
                echo -e "HTML Report: $HTML_REPORT"
                echo ""
                ;;
                
            2)
                log_message "INFO" "Starting Continuous Monitoring Mode (Ctrl+C to stop)"
                
                local interval=${SCAN_INTERVAL:-3600}
                
                while true; do
                    FINDINGS_CRITICAL=0
                    FINDINGS_HIGH=0
                    FINDINGS_MEDIUM=0
                    FINDINGS_LOW=0
                    FINDINGS_INFO=0
                    TOTAL_CHECKS=0
                    FINDINGS_ARRAY=()
                    HUNT_ID=$(openssl rand -hex 8)
                    TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
                    CURRENT_HUNT_LOG="${LOG_DIR}/hunt_${HUNT_ID}_${TIMESTAMP}.log"
                    
                    clear
                    display_banner
                    log_message "INFO" "Running continuous scan cycle..."
                    
                    download_threat_intel
                    hunt_malware
                    hunt_persistence
                    hunt_network
                    hunt_anomalies
                    
                    generate_report
                    
                    echo -e "\n${COLORS[YELLOW]}Next scan scheduled in ${interval}s... (Ctrl+C to stop)${COLORS[RESET]}"
                    sleep "$interval"
                done
                ;;
                
            3)
                log_message "INFO" "Executing Malware Analysis Module"
                hunt_malware
                generate_report
                ;;
                
            4)
                log_message "INFO" "Executing Network Analysis Module"
                hunt_network
                generate_report
                ;;
                
            5)
                log_message "INFO" "Executing Persistence Analysis Module"
                hunt_persistence
                generate_report
                ;;
                
            6)
                create_baseline
                ;;
                
            7)
                download_threat_intel
                ;;
                
            8)
                generate_report
                ;;
                
            9)
                log_message "INFO" "Cleaning session and exiting..."
                echo -e "${COLORS[GREEN]}Threat Hunt completed. Exiting...${COLORS[RESET]}"
                exit 0
                ;;
                
            *)
                echo -e "${COLORS[RED]}Invalid choice!${COLORS[RESET]}"
                sleep 1
                ;;
        esac
    done
}

# Trap Ctrl+C for graceful exit
trap 'echo -e "\n${COLORS[YELLOW]}[!] Interrupted by user${COLORS[RESET]}"; exit 0' INT

# Run main entry point
main "$@"