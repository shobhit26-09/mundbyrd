import re
BOT=re.compile(r"sqlmap|nikto|nmap|masscan|acunetix|wpscan|dirbuster|gobuster|zgrab|nuclei|havij|burpcollaborator",re.I)
TRAV=re.compile(r"(\.\./|\.\.\\|%2e%2e|/etc/passwd|boot\.ini)",re.I)
# command injection: shell substitution, pipes to shells, download-and-execute, netcat reverse shells
CMDI=re.compile(r"(\$\([^)]{2,}\)|`[^`]{2,}`|\|\s*(sh|bash|nc|id)\b|&&\s*(nc|curl|wget|id|cat)\b|;\s*(nc|curl|wget|id|cat)\b|\bnc\s+-[el]|/bin/(sh|bash)|curl\s+http[^|]*\|\s*(sh|bash)|wget\s+http)",re.I)
# SSRF: cloud metadata, loopback-only schemes, internal protocol handlers
SSRF=re.compile(r"(169\.254\.169\.254|metadata\.google\.internal|file://|gopher://|dict://|php://|jar://|expect://|https?://(localhost|127\.|0\.0\.0\.0|\[::1\]|10\.\d|192\.168\.|172\.(1[6-9]|2\d|3[01])\.))",re.I)
# JNDI / expression language injection (log4shell class)
JNDI=re.compile(r"(\$\{jndi:|\$\{(env|sys|lower|upper|base64|script|java):)",re.I)
# server-side template injection
SSTI=re.compile(r"(\{\{[^}]{0,40}[+*/%|(\\[\]'\"][^}]{0,40}\}\}|\$\{[^}]{1,40}[+*/|(\\[\]][^}]*\}|<%[^>]{2,}%>|#\{[^}]{1,40}\})",re.I)
# XXE
XXE=re.compile(r"<!ENTITY|<!DOCTYPE[^>]*\[",re.I)
def rule_reasons(text,ua):
    """Return rule reasons for normalized-decoded text. text = decoded path+values."""
    r=[]
    if TRAV.search(text):r.append("rule: path traversal pattern")
    if CMDI.search(text):r.append("rule: command injection pattern")
    if SSRF.search(text):r.append("rule: SSRF / internal-target pattern")
    if JNDI.search(text):r.append("rule: JNDI / expression injection pattern")
    if SSTI.search(text):r.append("rule: template injection pattern")
    if XXE.search(text):r.append("rule: XXE pattern")
    if BOT.search(ua or ""):r.append("rule: known scanner user-agent")
    return r
