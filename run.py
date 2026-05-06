"""
AIProtect - AI Session Runtime Security Agent (Windows POC)

Usage:
  python run.py demo                          # Run test simulator + monitor
  python run.py demo --no-bedrock             # Run without Bedrock (capture only)
  python run.py launch "claude"               # Wrap an agent command
  python run.py launch "cmd" --watch C:\\proj  # Wrap command, watch specific dir
  python run.py attach 12345                  # Attach to existing PID
  python run.py eval tests/scenarios_pilot.json   # Run benchmark harness
"""
import sys
import os
import signal
import threading
import argparse
import tempfile

# Ensure project root is on path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from session import AgentSession
from pipeline.events import EventBus
from pipeline.timing import TimingLogger
from monitors.file_monitor import FileMonitor
from monitors.process_monitor import ProcessMonitor
from monitors.network_monitor import NetworkMonitor
from dashboard.live_display import LiveDashboard


def main():
    parser = argparse.ArgumentParser(
        description="AIProtect - AI Session Runtime Security Agent"
    )
    parser.add_argument(
        "mode",
        choices=["launch", "attach", "demo", "eval"],
        help="launch: wrap a command | attach: monitor existing PID | demo: run test simulator | eval: run benchmark harness",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default="",
        help="Command to launch or PID to attach to",
    )
    parser.add_argument(
        "--watch",
        nargs="*",
        default=[],
        help="Directories to watch for file events",
    )
    parser.add_argument(
        "--no-bedrock",
        action="store_true",
        help="Disable Bedrock review (capture events only)",
    )
    parser.add_argument(
        "--no-dashboard",
        action="store_true",
        help="Run headless: skip the Rich TUI and exit when the agent process exits",
    )
    args = parser.parse_args()

    session = AgentSession()
    stop = threading.Event()
    timing_logger = TimingLogger(session.session_id) if os.environ.get("AIPROTECT_TIMING_LOG") == "1" else None
    event_bus = EventBus(timing_logger=timing_logger)

    # Determine watch paths
    if args.watch:
        watch_paths = args.watch
    elif args.mode == "demo":
        watch_paths = [os.path.join(tempfile.gettempdir(), "aiprotect_test")]
        os.makedirs(watch_paths[0], exist_ok=True)
    elif args.mode == "eval":
        # Match the harness's WORKSPACE — see tests/eval_harness.py.
        # Watching the repo root would create a self-monitoring loop because
        # TimingLogger writes to runs/<session>.jsonl inside it.
        watch_paths = [os.path.join(tempfile.gettempdir(), "aiprotect_eval")]
        os.makedirs(watch_paths[0], exist_ok=True)
    else:
        watch_paths = [os.getcwd()]

    watch_paths = [p for p in watch_paths if p and os.path.isdir(p)]

    # Setup session
    if args.mode == "launch":
        if not args.target:
            print("Error: launch mode requires a command. Example: python run.py launch \"claude\"")
            sys.exit(1)
        pid = session.launch(args.target)
        print(f"Launched: {args.target} (PID {pid})")
    elif args.mode == "attach":
        if not args.target:
            print("Error: attach mode requires a PID. Example: python run.py attach 12345")
            sys.exit(1)
        session.attach(int(args.target))
        print(f"Attached to PID {args.target}")
    elif args.mode == "demo":
        sim_path = os.path.join(os.path.dirname(__file__), "tests", "simulate_agent.py")
        pid = session.launch(f"{sys.executable} {sim_path}")
        print(f"Started simulator (PID {pid})")
    elif args.mode == "eval":
        if not args.target:
            print("Error: eval mode requires a manifest path. Example: python run.py eval tests/scenarios_pilot.json")
            sys.exit(1)
        harness_path = os.path.join(os.path.dirname(__file__), "tests", "eval_harness.py")
        env_session = os.environ.copy()
        env_session["AIPROTECT_SESSION_ID"] = session.session_id
        repeat = os.environ.get("AIPROTECT_EVAL_REPEAT", "1")
        delay = os.environ.get("AIPROTECT_EVAL_DELAY", "3.0")
        pid = session.launch(
            f"{sys.executable} {harness_path} {args.target} --session {session.session_id} "
            f"--repeat {repeat} --inter-scenario-delay {delay}"
        )
        print(f"Started eval harness (PID {pid}) with manifest {args.target} (repeat={repeat}, delay={delay})")

    print(f"Session: {session.session_id}")
    print(f"Watching: {', '.join(watch_paths)}")
    print(f"Bedrock: {'disabled' if args.no_bedrock else 'enabled'}")
    print("Starting monitors... (Ctrl+C to stop)\n")

    # Start monitors - try kernel mode first, fall back to user-mode
    kernel_mon = None
    file_mon = None
    proc_mon = None
    net_mon = None
    use_kernel = False

    try:
        from monitors.kernel_monitor import KernelMonitor
        kernel_mon = KernelMonitor(event_bus, session.session_id, timing_logger=timing_logger)
        kernel_mon.start()
        # Add all tracked PIDs to kernel monitor
        for p in session.tracked_pids:
            kernel_mon.add_pid(p)
        use_kernel = True
        print("[KERNEL MODE] Pre-action blocking enabled")
    except (OSError, ImportError, FileNotFoundError) as e:
        print(f"[USER MODE] Kernel drivers not available ({e})")
        print("[USER MODE] Falling back to observation-only monitors")
        file_mon = FileMonitor(event_bus, session.session_id, watch_paths)
        proc_mon = ProcessMonitor(event_bus, session)
        net_mon = NetworkMonitor(event_bus, session)
        file_mon.start()
        proc_mon.start()
        net_mon.start()

    # Start Bedrock reviewer
    reviewer = None
    if not args.no_bedrock:
        from pipeline.bedrock_reviewer import BedrockReviewer
        reviewer = BedrockReviewer(event_bus, timing_logger=timing_logger)
        reviewer.start()

    # Start dashboard
    dashboard = LiveDashboard(event_bus, session)

    def shutdown(sig=None, frame=None):
        print("\nShutting down...")
        stop.set()
        dashboard.stop()
        if kernel_mon:
            kernel_mon.stop()
        if file_mon:
            file_mon.stop()
        if proc_mon:
            proc_mon.stop()
        if net_mon:
            net_mon.stop()
        if reviewer:
            reviewer.stop()
        if timing_logger:
            timing_logger.close()

    signal.signal(signal.SIGINT, shutdown)
    try:
        signal.signal(signal.SIGBREAK, shutdown)
    except AttributeError:
        pass  # SIGBREAK is Windows-only

    try:
        if args.no_dashboard:
            print("[HEADLESS] dashboard disabled; waiting for agent process to exit")
            while not stop.is_set():
                if not session.is_alive():
                    print("[HEADLESS] agent process exited; shutting down")
                    break
                stop.wait(1.0)
            # Give Bedrock a final flush window for any in-flight verdicts.
            stop.wait(3.0)
            shutdown()
        else:
            dashboard.run()
    except KeyboardInterrupt:
        shutdown()
    except Exception as e:
        shutdown()
        print(f"Error: {e}")
        raise


if __name__ == "__main__":
    main()
