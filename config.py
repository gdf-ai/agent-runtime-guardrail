import os
from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"), override=True)

# AWS / Bedrock
# *_OVERRIDE env vars are honored over the .env-sourced defaults so that
# experiment drivers (E4 multi-region, E5 sweeps) can vary these without
# editing .env between runs.
AWS_REGION = os.getenv("AIPROTECT_AWS_REGION_OVERRIDE") or os.getenv("AWS_REGION", "us-east-1")
AWS_ACCESS_KEY_ID = os.getenv("AWS_ACCESS_KEY_ID")
AWS_SECRET_ACCESS_KEY = os.getenv("AWS_SECRET_ACCESS_KEY")
BEDROCK_MODEL_ID = (
    os.getenv("AIPROTECT_BEDROCK_MODEL_OVERRIDE")
    # Set BEDROCK_MODEL_ID in your .env to a Bedrock inference-profile ARN
    # in your own AWS account, e.g.
    #   arn:aws:bedrock:us-east-1:<YOUR_ACCOUNT_ID>:inference-profile/us.anthropic.claude-haiku-4-5-20251001-v1:0
    or os.getenv("BEDROCK_MODEL_ID", "us.anthropic.claude-haiku-4-5-20251001-v1:0")
)

# Monitoring intervals (seconds)
PROCESS_POLL_INTERVAL = 1.0
NETWORK_POLL_INTERVAL = 0.5
DASHBOARD_REFRESH_INTERVAL = 0.5

# Bedrock batching (env-overridable for E5 cost-vs-latency Pareto sweep)
BEDROCK_BATCH_DELAY = float(os.getenv("BEDROCK_BATCH_DELAY", "2.0"))  # seconds to collect events before sending
BEDROCK_MAX_BATCH = int(os.getenv("BEDROCK_MAX_BATCH", "10"))  # max events per API call
BEDROCK_MAX_CALLS = int(os.getenv("BEDROCK_MAX_CALLS", "100"))  # hard cap per session to prevent runaway costs (overridable for E1 replays)

# Sensitive paths (for context in events, not filtering)
SENSITIVE_PATHS = [
    "C:\\Windows",
    "C:\\Program Files",
    os.path.expanduser("~\\.ssh"),
    os.path.expanduser("~\\.aws"),
]

# Network - localhost connections are noise
IGNORE_LOCALHOST = {"127.0.0.1", "::1", "0.0.0.0"}

# Kernel mode
KERNEL_VERDICT_TIMEOUT = 4.0  # Python-side timeout (1s buffer before kernel's 5s)
