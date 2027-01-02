"""Ensure the management binary does not link writable or execution services."""
import subprocess
import sys

nm, executable = sys.argv[1:3]
symbols = subprocess.check_output([nm, "-C", executable], text=True, timeout=60)
if len(sys.argv) == 4 and sys.argv[3] == "--synthetic":
    forbidden = ("agentguard::gateway::", "agentguard::durable::Gateway",
                 "agentguard::local::", "agentguard::filesystem::",
                 "agentguard::orchestration::", "agentguard::ollama::")
else:
    forbidden = ("agentguard::storage::Store", "agentguard::approval::Service",
                 "agentguard::budget::Service", "agentguard::gateway::",
                 "agentguard::durable::", "agentguard::local::",
                 "agentguard::filesystem::", "agentguard::orchestration::")
if any(name in symbols for name in forbidden):
    sys.exit("management executable links a forbidden authority interface")
