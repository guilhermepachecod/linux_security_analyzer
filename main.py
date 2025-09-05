#!/usr/bin/env python3

import subprocess
import os
import re
from datetime import datetime

# --- Configuration ---
LOG_FILES_TO_CHECK = {
    "auth": ["/var/log/auth.log", "/var/log/secure"], # Debian/Ubuntu, RHEL/CentOS
    "syslog": ["/var/log/syslog", "/var/log/messages"] # Debian/Ubuntu, RHEL/CentOS
}
FAILED_LOGIN_THRESHOLD = 10
SSH_CONFIG_PATH = "/etc/ssh/sshd_config"
WORLD_WRITABLE_DIRS_TO_CHECK = ["/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/home"]
SUSPICIOUS_PROCESS_PATHS = ["/tmp", "/dev/shm"]

# --- Helper Functions ---
def run_command(command, shell=False, check=False):
    """Runs a system command and returns its output."""
    try:
        process = subprocess.run(command, capture_output=True, text=True, shell=shell, check=check)
        return process.stdout.strip(), process.stderr.strip()
    except subprocess.CalledProcessError as e:
        # print(f"  [!] Error executing command '{' '.join(command_str if isinstance(command_str, list) else command_str)}': {e.stderr}")
        return None, str(e)
    except FileNotFoundError:
        # print(f"  [!] Command not found: {command[0] if isinstance(command, list) else command.split()[0]}")
        return None, f"Command not found: {command[0] if isinstance(command, list) else command.split()[0]}"
    except Exception as e:
        # print(f"  [!] An unexpected error occurred: {e}")
        return None, str(e)

def print_section_header(title):
    """Prints a formatted section header."""
    print("\n" + "="*60)
    print(f"## {title}")
    print("="*60)

def print_subsection_header(title):
    """Prints a formatted subsection header."""
    print(f"\n--- {title} ---")

def print_info(message):
    """Prints an informational message."""
    print(f"  [INFO] {message}")

def print_warning(message):
    """Prints a warning message."""
    print(f"  [WARN] {message}")

def print_critical(message):
    """Prints a critical message."""
    print(f"  [CRIT] {message}")

def print_suggestion(message):
    """Prints a suggestion."""
    print(f"  [SUGG] {message}")

def find_file_or_log(file_list):
    """Finds the first existing file from a list."""
    for f_path in file_list:
        if os.path.exists(f_path):
            return f_path
    return None

# --- Check Functions ---

def check_system_info():
    """Displays basic system information."""
    print_section_header("System Information")
    uname_out, _ = run_command(["uname", "-a"])
    if uname_out:
        print_info(f"Kernel Information: {uname_out}")

    distro_info = None
    if os.path.exists("/etc/os-release"):
        with open("/etc/os-release", "r") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    distro_info = line.split("=")[1].strip().strip('"')
                    break
    elif os.path.exists("/etc/lsb-release"):
         with open("/etc/lsb-release", "r") as f:
            for line in f:
                if line.startswith("DISTRIB_DESCRIPTION="):
                    distro_info = line.split("=")[1].strip().strip('"')
                    break
    if distro_info:
        print_info(f"Distribution: {distro_info}")
    else:
        print_warning("Could not determine Linux distribution.")

    uptime_out, _ = run_command(["uptime", "-p"])
    if uptime_out:
        print_info(f"System Uptime: {uptime_out}")

def check_user_privileges():
    """Checks for users with UID 0 and NOPASSWD in sudoers."""
    print_section_header("User and Privilege Analysis")

    print_subsection_header("Root Users (UID 0)")
    try:
        with open("/etc/passwd", "r") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) > 2 and parts[2] == "0":
                    if parts[0] == "root":
                        print_info(f"Standard root account: {parts[0]}")
                    else:
                        print_critical(f"Additional account with UID 0 found: {parts[0]}")
    except FileNotFoundError:
        print_warning("/etc/passwd not found.")
    except Exception as e:
        print_warning(f"Could not read /etc/passwd: {e}")


    print_subsection_header("Sudoers NOPASSWD Entries")
    print_info("Checking for NOPASSWD entries in /etc/sudoers and /etc/sudoers.d/.")
    print_suggestion("This check requires sudo privileges to be fully effective for /etc/sudoers itself if permissions are restrictive.")
    print_suggestion("Manually review /etc/sudoers and files in /etc/sudoers.d/ for `NOPASSWD` directives.")

    nopasswd_found = False
    sudoers_files = ["/etc/sudoers"]
    if os.path.isdir("/etc/sudoers.d"):
        try:
            for f_name in os.listdir("/etc/sudoers.d"):
                if f_name == "README": # Skip README
                    continue
                sudoers_files.append(os.path.join("/etc/sudoers.d", f_name))
        except PermissionError:
            print_warning("Permission denied when trying to list /etc/sudoers.d. Run with sudo for a full check.")
        except Exception as e:
            print_warning(f"Could not access /etc/sudoers.d: {e}")


    for s_file in sudoers_files:
        try:
            # Try with 'sudo cat' if direct read fails, common for /etc/sudoers
            # This is a security risk if the script itself is compromised.
            # For now, we'll try direct read and advise manual check or sudo.
            with open(s_file, "r") as f:
                content = f.readlines()
            # Alternatively, to attempt with sudo (use with caution):
            # content_out, content_err = run_command(["sudo", "cat", s_file])
            # if content_out is None:
            # print_warning(f"Could not read {s_file}, even with sudo attempt: {content_err}")
            # continue
            # content = content_out.splitlines()

            for i, line in enumerate(content):
                line_stripped = line.strip()
                if "NOPASSWD:" in line_stripped and not line_stripped.startswith("#"):
                    print_warning(f"Potential NOPASSWD entry found in {s_file} (line {i+1}): {line_stripped}")
                    nopasswd_found = True
        except PermissionError:
            print_warning(f"Permission denied reading {s_file}. Check manually or run script with sudo.")
        except FileNotFoundError:
            pass # If a file from sudoers.d was removed during iteration
        except Exception as e:
            print_warning(f"Error reading {s_file}: {e}")

    if not nopasswd_found:
        print_info("No obvious NOPASSWD entries found through basic string matching (manual review still recommended).")


def check_software_vulnerabilities():
    """Checks installed packages and looks for CVS."""
    print_section_header("Software and Potential Vulnerability Checks")

    print_subsection_header("CVS (Concurrent Versions System) Check")
    cvs_path_out, _ = run_command(["which", "cvs"])
    if cvs_path_out:
        print_warning(f"CVS client/server seems to be installed: {cvs_path_out}")
        cvs_version_out, _ = run_command(["cvs", "--version"])
        if cvs_version_out:
            print_info(f"CVS Version: {cvs_version_out.splitlines()[0]}")
        print_suggestion("CVS is an older version control system. Ensure it's needed and kept up-to-date. Check its version against known CVEs.")
    else:
        print_info("CVS command not found. Likely not installed.")

    print_subsection_header("Installed Packages & Vulnerability Management")
    package_manager = None
    list_cmd = None
    security_update_cmd = None
    vulnerability_check_advice = None

    if run_command(["which", "dpkg"])[0]: # Debian/Ubuntu based
        package_manager = "apt/dpkg"
        list_cmd = ["dpkg", "-l"] # Basic list, not showing versions in a simple format here
        security_update_cmd = "sudo apt update && sudo apt list --upgradable"
        vulnerability_check_advice = "Use 'sudo apt update' then 'sudo apt list --upgradable'. Also consider tools like 'unattended-upgrades' for automatic security updates and 'apt-get changelog <package>' to review changes. For specific CVE checking, you might need tools like 'debsecan' or to manually check versions."
        print_info("Detected Debian-based system (dpkg/apt).")

    elif run_command(["which", "rpm"])[0]: # RHEL/CentOS/Fedora based
        package_manager = "rpm/yum/dnf"
        list_cmd = ["rpm", "-qa"] # Basic list
        if run_command(["which", "dnf"])[0]:
            security_update_cmd = "sudo dnf check-update --security"
            vulnerability_check_advice = "Use 'sudo dnf check-update --security' or 'sudo yum updateinfo list security all'. Keep your system updated with 'sudo dnf upgrade --security'."
        elif run_command(["which", "yum"])[0]:
            security_update_cmd = "sudo yum updateinfo list security all"
            vulnerability_check_advice = "Use 'sudo yum updateinfo list security all'. Keep your system updated with 'sudo yum update --security'."
        print_info("Detected RPM-based system (rpm/yum/dnf).")

    else:
        print_warning("Could not determine primary package manager (dpkg or rpm).")
        print_suggestion("Manually list your installed packages and check their versions against known CVE databases (e.g., NVD, vendor advisories).")
        return

    if package_manager:
        print_info(f"Listing installed packages using {package_manager} (this might be a long list)...")
        # packages_out, packages_err = run_command(list_cmd)
        # if packages_out:
        #     # Limiting output for brevity in this example
        #     # print_info("First 10 packages (example):")
        #     # for line in packages_out.splitlines()[:10]:
        #     #     print(f"    {line}")
        #     print_info("Successfully listed packages (output suppressed for brevity in this script).")
        #     print_info(f"Found {len(packages_out.splitlines())} packages.")
        # else:
        #     print_warning(f"Could not list packages using '{' '.join(list_cmd)}': {packages_err}")
        print_info(f"To list packages, you can manually run: {' '.join(list_cmd)}")


        print_suggestion("Regularly check for security updates!")
        if security_update_cmd:
            print_suggestion(f"Use a command like: '{security_update_cmd}'")
        if vulnerability_check_advice:
            print_suggestion(vulnerability_check_advice)
        print_suggestion("Consider tools like 'needs-restarting' (on RHEL/CentOS based systems with 'yum-utils' or 'dnf-utils') or 'checkrestart' (from 'debian-goodies' on Debian/Ubuntu) to see if services need restarting after updates.")


def check_network_config():
    """Checks listening ports and basic SSH configuration."""
    print_section_header("Network Configuration Analysis")

    print_subsection_header("Listening TCP/UDP Ports")
    print_info("Listing all listening TCP and UDP ports (requires 'ss' command)...")
    # Try to use ss, fallback to netstat if ss is not available
    ss_command = ["ss", "-tulnp"] # TCP, UDP, Listening, Numeric, Processes
    netstat_command = ["netstat", "-tulnp"] # Similar flags

    ports_out, ports_err = run_command(ss_command)
    if ports_out is None or "command not found" in ports_err.lower():
        print_warning("'ss' command not found or failed. Trying 'netstat'...")
        ports_out, ports_err = run_command(netstat_command)

    if ports_out:
        print_info("Listening Ports:")
        print(ports_out)
        print_suggestion("Review these ports. Ensure no unexpected services are listening. Use firewalls (ufw, firewalld, iptables) to restrict access.")
    else:
        print_warning(f"Could not list listening ports. Error: {ports_err}")
        print_suggestion("Ensure 'ss' or 'netstat' (from net-tools package) is installed.")

    print_subsection_header("SSH Server Configuration (sshd_config)")
    if os.path.exists(SSH_CONFIG_PATH):
        print_info(f"Analyzing {SSH_CONFIG_PATH}...")
        try:
            with open(SSH_CONFIG_PATH, "r") as f:
                config_lines = f.readlines()

            ssh_settings_to_check = {
                "PermitRootLogin": {"expected": ["no", "prohibit-password"], "level": "CRIT"},
                "PasswordAuthentication": {"expected": ["no"], "level": "WARN"},
                "PubkeyAuthentication": {"expected": ["yes"], "level": "INFO"}, # Should be yes if PasswordAuth is no
                "PermitEmptyPasswords": {"expected": ["no"], "level": "CRIT"},
                "X11Forwarding": {"expected": ["no"], "level": "WARN"}, # If not needed
                "ClientAliveInterval": {"expected_present": True, "level": "INFO"}, # Good to have
                "ClientAliveCountMax": {"expected_present": True, "level": "INFO"}, # Good to have
                "Protocol": {"expected": ["2"], "level": "CRIT"},
                "UsePAM": {"expected": ["yes"], "level": "INFO"}, # Usually good for security
                "ChallengeResponseAuthentication": {"expected": ["no"], "level": "WARN"}, # Often disabled if PasswordAuth is no
            }
            current_settings = {}
            for line in config_lines:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(maxsplit=1)
                if len(parts) == 2:
                    current_settings[parts[0]] = parts[1]

            for key, checks in ssh_settings_to_check.items():
                val = current_settings.get(key)
                if val is not None:
                    print_info(f"  {key}: {val}")
                    if "expected" in checks and val.lower() not in checks["expected"]:
                        msg = f"SSH setting '{key}' is '{val}'. Recommended: '{', '.join(checks['expected'])}'."
                        if checks["level"] == "CRIT": print_critical(msg)
                        else: print_warning(msg)
                elif "expected_present" in checks and checks["expected_present"]:
                     print_warning(f"SSH setting '{key}' is not explicitly set. Consider configuring it.")
                elif "expected" in checks : # Key is not set, and we have an expectation for its value
                    # Default values for SSH are usually secure for critical items like Protocol 2
                    # but good to highlight if not explicitly set for others.
                    if key not in ["Protocol"]: # Protocol 2 is default if not set.
                         print_warning(f"SSH setting '{key}' is not explicitly set. Default may apply, but review is recommended (e.g., for '{', '.join(checks['expected'])}').")


            if "PermitRootLogin" not in current_settings:
                 print_critical("SSH setting 'PermitRootLogin' is not explicitly set. Default might allow root login with password on some older systems or if PAM is misconfigured. Set to 'no' or 'prohibit-password'.")
            if "PasswordAuthentication" not in current_settings and "PubkeyAuthentication" not in current_settings:
                print_warning("Neither 'PasswordAuthentication' nor 'PubkeyAuthentication' are explicitly set. Review defaults and ensure strong authentication.")


        except PermissionError:
            print_warning(f"Permission denied reading {SSH_CONFIG_PATH}. Run with sudo or check manually.")
        except Exception as e:
            print_warning(f"Error reading or parsing {SSH_CONFIG_PATH}: {e}")
    else:
        print_warning(f"SSH configuration file {SSH_CONFIG_PATH} not found. Is an SSH server installed?")

def check_file_permissions():
    """Checks for world-writable files and SUID/SGID executables."""
    print_section_header("File System Permission Checks")

    print_subsection_header("World-Writable Files in System Directories")
    print_info(f"Searching for world-writable files in: {', '.join(WORLD_WRITABLE_DIRS_TO_CHECK)}")
    print_suggestion("World-writable files can sometimes be a security risk if in sensitive locations.")
    found_ww = False
    for dir_to_check in WORLD_WRITABLE_DIRS_TO_CHECK:
        if not os.path.isdir(dir_to_check):
            print_warning(f"Directory {dir_to_check} not found, skipping.")
            continue
        # Using find command for efficiency and proper permission checking
        # -perm /o+w means any of the 'other' write bits are set.
        # Using -type f to find only files.
        # Using -type d for directories.
        # We'll check for files here primarily.
        cmd = ["find", dir_to_check, "-xdev", "-type", "f", "-perm", "-002", "-print"] # -002 means writable by others
        ww_files_out, ww_files_err = run_command(cmd)
        if ww_files_err and "permission denied" in ww_files_err.lower():
             print_warning(f"Permission denied during search in {dir_to_check}. Some files may be missed. Run with sudo for full scan.")
        if ww_files_out:
            for ff_path in ww_files_out.splitlines():
                print_warning(f"World-writable file: {ff_path}")
                found_ww = True
    if not found_ww:
        print_info("No world-writable files found in the checked system directories (or no permission to search).")

    print_subsection_header("SUID/SGID Executables")
    print_info("Searching for SUID/SGID executables. These files run with elevated privileges.")
    print_suggestion("Review this list carefully. Ensure these permissions are intentional and necessary.")
    # Find SUID: -perm /4000 or -perm /u+s
    # Find SGID: -perm /2000 or -perm /g+s
    # We will search for files (-type f) that are executable (-executable) and have SUID or SGID bit
    # This might require sudo to scan all directories.
    cmd_suid = ["find", "/", "-xdev", "-type", "f", "-perm", "/u+s", "-print"] # SUID
    cmd_sgid = ["find", "/", "-xdev", "-type", "f", "-perm", "/g+s", "-print"] # SGID

    suid_files_out, suid_files_err = run_command(cmd_suid)
    sgid_files_out, sgid_files_err = run_command(cmd_sgid)

    if suid_files_err and "permission denied" in suid_files_err.lower():
        print_warning("Permission denied during SUID file search in some directories. Run with sudo for a full scan.")
    if sgid_files_err and "permission denied" in sgid_files_err.lower():
        print_warning("Permission denied during SGID file search in some directories. Run with sudo for a full scan.")

    found_suid_sgid = False
    if suid_files_out:
        print_warning("SUID files found:")
        for f_path in suid_files_out.splitlines():
            if f_path.strip():
                print(f"  - SUID: {f_path}")
                found_suid_sgid = True
    if sgid_files_out:
        print_warning("SGID files found:")
        for f_path in sgid_files_out.splitlines():
            if f_path.strip():
                print(f"  - SGID: {f_path}")
                found_suid_sgid = True

    if not found_suid_sgid:
        print_info("No SUID/SGID executable files found (or no permission to search all locations).")

def analyze_logs():
    """Performs a very basic analysis of log files."""
    print_section_header("Basic Log Analysis")

    auth_log_path = find_file_or_log(LOG_FILES_TO_CHECK["auth"])
    if auth_log_path:
        print_subsection_header(f"Failed Login Attempts (from {auth_log_path})")
        try:
            # Using grep for efficiency with potentially large log files.
            # This is a basic check and might need adjustment for different log formats.
            # Requires read access to the log file (often needs sudo).
            # We look for "Failed password"
            grep_cmd = ["grep", "-ic", "Failed password", auth_log_path]
            # Some systems might use "authentication failure"
            grep_cmd_alt = ["grep", "-ic", "authentication failure", auth_log_path]

            failed_logins_out, failed_logins_err = run_command(grep_cmd)
            count = 0
            if failed_logins_out and failed_logins_out.strip().isdigit():
                count += int(failed_logins_out.strip())
            elif failed_logins_err and "permission denied" in failed_logins_err.lower():
                print_warning(f"Permission denied reading {auth_log_path} for failed login check. Run with sudo.")
            elif failed_logins_err:
                 print_info(f"Grep for 'Failed password' in {auth_log_path} produced an error or no results: {failed_logins_err[:100]}")


            failed_logins_alt_out, failed_logins_alt_err = run_command(grep_cmd_alt)
            if failed_logins_alt_out and failed_logins_alt_out.strip().isdigit():
                count += int(failed_logins_alt_out.strip())
            elif failed_logins_alt_err and "permission denied" in failed_logins_alt_err.lower() and not failed_logins_err: # Avoid double warning
                print_warning(f"Permission denied reading {auth_log_path} for failed login check (alt). Run with sudo.")
            elif failed_logins_alt_err:
                 print_info(f"Grep for 'authentication failure' in {auth_log_path} produced an error or no results: {failed_logins_alt_err[:100]}")


            if count > 0:
                msg = f"Found {count} instances of 'Failed password' or 'authentication failure' in {auth_log_path}."
                if count > FAILED_LOGIN_THRESHOLD:
                    print_critical(msg + " This might indicate brute-force attempts.")
                else:
                    print_warning(msg)
                print_suggestion("Review the log for details. Consider tools like 'fail2ban'.")
            else:
                if not failed_logins_err or not failed_logins_alt_err or "No such file" not in (failed_logins_err + failed_logins_alt_err): # if no error or just no matches
                    print_info(f"No 'Failed password' or 'authentication failure' messages found in {auth_log_path} (or logs were inaccessible).")

        except Exception as e:
            print_warning(f"Could not analyze {auth_log_path}: {e}")
    else:
        print_warning(f"Could not find a common authentication log file ({'/'.join(LOG_FILES_TO_CHECK['auth'])}).")

    # Add more log checks here (e.g., for kernel errors in syslog/messages)
    sys_log_path = find_file_or_log(LOG_FILES_TO_CHECK["syslog"])
    if sys_log_path:
        print_subsection_header(f"Kernel/System Errors (from {sys_log_path})")
        try:
            # Search for common error keywords. This is very basic.
            error_keywords = ["error", "critical", "failure", "segfault", "oom-killer"] # oom-killer for out of memory
            found_system_errors = False
            # Reading last N lines is safer than whole file if large
            # tail_cmd = ["tail", "-n", "500", sys_log_path]
            # Instead, we'll use grep for specific keywords if possible. This requires log access.
            print_info(f"Checking for keywords {error_keywords} in recent parts of {sys_log_path} (conceptual).")
            print_suggestion(f"Manually review {sys_log_path} or use `journalctl -p err..alert` if using systemd for critical system messages.")
            # A full grep on large syslogs can be slow. The user should use dedicated log tools.
            # For demonstration, a very simple check on a few lines could be done, but it's not robust.
            # Example:
            # with open(sys_log_path, "r") as f: # This could fail due to permissions or large file
            #    for line_num, line in enumerate(f): # Inefficient for large files
            #        if any(keyword in line.lower() for keyword in error_keywords):
            #            print_warning(f"Potential error keyword found in {sys_log_path} (line ~{line_num}): {line.strip()[:100]}...")
            #            found_system_errors = True
            #            if line_num > 2000 : break # Stop after some lines to avoid huge output
            # if not found_system_errors:
            #    print_info(f"No obvious critical error keywords found in initial scan of {sys_log_path}.")
        except PermissionError:
             print_warning(f"Permission denied when trying to read {sys_log_path}. Run with sudo for checks.")
        except Exception as e:
            print_warning(f"Error accessing or reading {sys_log_path}: {e}")

    else:
        print_warning(f"Could not find a common system log file ({'/'.join(LOG_FILES_TO_CHECK['syslog'])}).")


def check_suspicious_processes():
    """Looks for processes running from suspicious locations."""
    print_section_header("Basic Process Checks")
    print_info(f"Checking for processes running from potentially suspicious paths: {', '.join(SUSPICIOUS_PROCESS_PATHS)}")
    print_suggestion("Processes running from /tmp or /dev/shm can sometimes be indicative of malware.")

    # Using ps command. The exact fields and parsing can be tricky.
    # `ps aux` or `ps -eo pid,args`
    # We want to find the executable path. `ps e` shows environment, `ps aux` is common.
    # For executables in /tmp, we can check /proc/[pid]/exe symlink
    found_suspicious_proc = False
    try:
        pids_out, pids_err = run_command(["ps", "-eo", "pid"])
        if not pids_out:
            print_warning(f"Could not get PID list: {pids_err}")
            return

        for pid in pids_out.splitlines():
            pid = pid.strip()
            if not pid.isdigit() or pid == "PID":
                continue
            try:
                exe_path = os.readlink(f"/proc/{pid}/exe")
                cmdline_path = f"/proc/{pid}/cmdline"
                cmdline = "N/A"
                if os.path.exists(cmdline_path):
                    with open(cmdline_path, "r") as f_cmd:
                        cmdline = f_cmd.read().replace("\0", " ").strip()

                for suspicious_dir in SUSPICIOUS_PROCESS_PATHS:
                    if exe_path.startswith(suspicious_dir):
                        print_critical(f"Process PID {pid} running from suspicious path: {exe_path} (Cmd: {cmdline})")
                        found_suspicious_proc = True
            except FileNotFoundError: # Process might have terminated
                pass
            except PermissionError:
                # print_warning(f"Permission denied accessing /proc/{pid}/exe. Run with sudo for full check.")
                # This can be noisy, so only print once
                if not hasattr(check_suspicious_processes, "permission_warned"):
                    print_warning("Permission denied accessing some /proc/[pid]/exe paths. Run with sudo for a complete process check.")
                    check_suspicious_processes.permission_warned = True # static variable for function
            except Exception as e:
                print_warning(f"Error checking PID {pid}: {e}")

        if not found_suspicious_proc and not hasattr(check_suspicious_processes, "permission_warned"):
            print_info("No processes found running directly from monitored suspicious paths based on /proc/[pid]/exe.")
        elif not found_suspicious_proc and hasattr(check_suspicious_processes, "permission_warned"):
            print_info("No processes found running directly from monitored suspicious paths based on accessible /proc/[pid]/exe entries.")


    except Exception as e:
        print_warning(f"Could not perform process checks: {e}")

# --- Main Execution ---
if __name__ == "__main__":
    print("="*60)
    print("## Linux System Security Analyzer (Basic) ##")
    print(f"## Report Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ##")
    print("="*60)
    print("\nIMPORTANT: This script provides a basic overview and is NOT a substitute for")
    print("professional security audits or comprehensive tools like Lynis or OpenSCAP.")
    print("Some checks may require sudo privileges for full accuracy.\n")

    # Check if running as root, as some checks are more effective
    if os.geteuid() != 0:
        print_warning("This script is not running as root. Some checks might be limited (e.g., reading certain logs or /etc/sudoers, full process inspection). For more comprehensive results, consider running with 'sudo'.\n")

    check_system_info()
    check_user_privileges()
    check_software_vulnerabilities()
    check_network_config()
    check_file_permissions()
    analyze_logs()
    check_suspicious_processes()

    print_section_header("Recommendations & Next Steps")
    print_info("1. Keep your system and all software up-to-date with security patches.")
    print_info("2. Regularly review system logs for unusual activity.")
    print_info("3. Use strong, unique passwords and consider multi-factor authentication (MFA).")
    print_info("4. Configure a host-based firewall (e.g., ufw, firewalld).")
    print_info("5. Disable or uninstall any unnecessary services.")
    print_info("6. Perform regular backups of important data.")
    print_critical("7. For thorough security auditing, use dedicated tools such as:")
    print_suggestion("   - Lynis (system hardening audit)")
    print_suggestion("   - chkrootkit and rkhunter (rootkit scanners)")
    print_suggestion("   - OpenSCAP (security compliance)")
    print_suggestion("   - Your distribution's package audit tools (e.g., 'debsecan' for Debian, 'dnf updateinfo --list sec' for Fedora/RHEL).")
    print_suggestion("   - Vulnerability scanners like OpenVAS or Nessus for network-level checks.")
    print_info("8. Review the warnings and critical items reported by this script and investigate them.")

    print("\n" + "="*60)
    print("## Analysis Complete ##")
    print("="*60)