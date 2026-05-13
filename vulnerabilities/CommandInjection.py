# Imports
import os
import sys
import subprocess
import re


# Low Vulnerability - Fixed
def cmd_injection_low(query):
    # Input validation: only allow valid IP addresses and hostnames
    if not _is_valid_target(query):
        return "Error: Invalid input. Only IP addresses and hostnames are allowed."
    
    try:
        if "win" in sys.platform:
            # Use subprocess.run with static argument list, no shell
            result = subprocess.run(['ping', query], capture_output=True, text=True, timeout=10)
        elif "linux" in sys.platform:
            # Use subprocess.run with static argument list, no shell
            result = subprocess.run(['ping', '-c', '4', query], capture_output=True, text=True, timeout=10)
        else:
            return "Error: Unsupported platform"
        
        # Combine stdout and stderr for output
        output = result.stdout
        if result.stderr:
            output += "\nErrors:\n" + result.stderr
            
        return output
    except subprocess.TimeoutExpired:
        return "Error: Ping command timed out"
    except Exception as e:
        return f"Error: {str(e)}"


def _is_valid_target(target):
    """
    Validate that the target is a valid IP address or hostname.
    Reject any input containing shell metacharacters or suspicious patterns.
    """
    if not target or len(target) > 253:  # Max hostname length
        return False
    
    # Check for shell metacharacters and suspicious patterns
    dangerous_chars = [';', '&', '|', '$', '`', '(', ')', '{', '}', '[', ']', 
                      '<', '>', '"', "'", '\\', '\n', '\r', '\t']
    for char in dangerous_chars:
        if char in target:
            return False
    
    # Allow only alphanumeric characters, dots, hyphens, and colons (for IPv6)
    if not re.match(r'^[a-zA-Z0-9\.\-:]+$', target):
        return False
    
    # Basic IP address validation (IPv4 and IPv6)
    ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    ipv6_pattern = r'^([0-9a-fA-F]{0,4}:){1,7}[0-9a-fA-F]{0,4}$'
    
    # Basic hostname validation
    hostname_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$'
    
    if re.match(ipv4_pattern, target):
        # Additional IPv4 validation - check octets are <= 255
        octets = target.split('.')
        for octet in octets:
            if int(octet) > 255:
                return False
        return True
    elif re.match(ipv6_pattern, target):
        return True
    elif re.match(hostname_pattern, target):
        return True
    
    return False


# Medium Vulnerability - Fixed
def cmd_injection_medium(query):
    # Use the same secure implementation as low level
    # The original filtering is now redundant since cmd_injection_low is secure
    return cmd_injection_low(query)


# Hard Vulnerability - Fixed  
def cmd_injection_hard(query):
    # Use the same secure implementation as low level
    # The original filtering is now redundant since cmd_injection_low is secure
    return cmd_injection_low(query)
