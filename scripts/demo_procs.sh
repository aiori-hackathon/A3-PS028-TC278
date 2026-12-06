# shellcheck shell=bash
# Sourced by scripts/demo.sh: which processes in the lab namespaces the demo may stop.
#
# The demo stops only the client-side processes that its own run started: the client (curl, or the
# Chromium runner with its Playwright driver and browser processes, all under runuser) and the run's
# tcpdump. It never stops a lab daemon: hostapd and wpa_supplicant (started by setup.sh for the wifi
# link) or nginx and the DNS server (the orchestrator starts and stops those itself). Anything else is
# named on screen and left running.

DEMO_DAEMON_RE='(^|/)(hostapd|wpa_supplicant|nginx)([ :]|$)|hl_dns[.]py'
DEMO_CLIENT_RE='(^|/)(curl|runuser|tcpdump|node|chrome|chromium|headless_shell|chrome_crashpad_handler)( |$)|client_chromium[.]py|client_curl[.]py|ms-playwright'

# demo_proc_plan BEFORE: "PID ARGS" lines on stdin (the processes in the lab namespaces now) -> one line
# per process, "KIND PID ARGS", KIND being:
#   daemon  a lab daemon: never stopped
#   stop    not in BEFORE (the space-separated PIDs present just before the run) and a client-side process
#   other   anything else: named, left running
demo_proc_plan() {
    awk -v before=" $1 " -v dre="$DEMO_DAEMON_RE" -v cre="$DEMO_CLIENT_RE" '
        NF {
            pid = $1; args = $0; sub(/^[ \t]*[0-9]+[ \t]+/, "", args)
            if (args ~ dre) kind = "daemon"
            else if (index(before, " " pid " ") == 0 && args ~ cre) kind = "stop"
            else kind = "other"
            print kind, pid, args
        }'
}
