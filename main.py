#!/usr/bin/env python3
"""
SSH SOCKS5 Tunnel Manager with HTTPS Health Checks
Creates and maintains an SSH SOCKS5 tunnel with automatic restart on failure
"""

import subprocess
import time
import threading
import signal
import sys
import logging
import urllib.request
import urllib.error
import ssl
from typing import Optional

# Configure logging
logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)


class SSHTunnelManager:
    def __init__(
        self,
        ssh_host: str,
        ssh_user: str,
        ssh_port: int = 22,
        socks_port: int = 1080,
        check_interval: int = 10,
        max_failures: int = 3,
        ssh_key_path: Optional[str] = None,
        health_check_url: str = "https://www.google.com/generate_204",
        health_check_timeout: int = 10,
    ):
        """
        Initialize SSH Tunnel Manager

        Args:
            ssh_host: SSH server hostname or IP
            ssh_user: SSH username
            ssh_port: SSH server port (default: 22)
            socks_port: Local SOCKS5 port (default: 1080)
            check_interval: Health check interval in seconds (default: 10)
            max_failures: Maximum consecutive failures before restart (default: 3)
            ssh_key_path: Path to SSH private key (optional)
            health_check_url: URL to test HTTPS connectivity through SOCKS5
            health_check_timeout: Timeout for health check in seconds
        """
        self.ssh_host = ssh_host
        self.ssh_user = ssh_user
        self.ssh_port = ssh_port
        self.socks_port = socks_port
        self.check_interval = check_interval
        self.max_failures = max_failures
        self.ssh_key_path = ssh_key_path
        self.health_check_url = health_check_url
        self.health_check_timeout = health_check_timeout

        self.ssh_process = None
        self.consecutive_failures = 0
        self.running = False
        self.health_check_thread = None

        # Configure SOCKS5 proxy for urllib
        self.proxy_handler = urllib.request.ProxyHandler(
            {
                "http": f"socks5h://127.0.0.1:{self.socks_port}",
                "https": f"socks5h://127.0.0.1:{self.socks_port}",
            }
        )

    def start_ssh_tunnel(self) -> bool:
        """Start the SSH SOCKS5 tunnel"""
        try:
            # Build SSH command
            ssh_cmd = [
                "ssh",
                "-N",  # No remote command
                "-D",
                str(self.socks_port),  # SOCKS5 proxy
                "-p",
                str(self.ssh_port),  # SSH port
            ]

            # Add SSH key if provided
            if self.ssh_key_path:
                ssh_cmd.extend(["-i", self.ssh_key_path])

            # Add user@host
            ssh_cmd.append(f"{self.ssh_user}@{self.ssh_host}")

            logger.info(f"Starting SSH tunnel: {' '.join(ssh_cmd)}")
            self.ssh_process = subprocess.Popen(
                ssh_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
            )

            # Wait a moment for the tunnel to establish
            time.sleep(3)

            if self.ssh_process.poll() is not None:
                stderr = (
                    self.ssh_process.stderr.read().decode()
                    if self.ssh_process.stderr
                    else ""
                )
                logger.error(f"SSH tunnel failed to start: {stderr}")
                return False

            logger.info(f"SSH SOCKS5 tunnel started on port {self.socks_port}")
            return True

        except Exception as e:
            logger.error(f"Failed to start SSH tunnel: {e}")
            return False

    def check_tunnel_health(self) -> bool:
        """
        Check if the SOCKS5 tunnel is working by making an HTTPS request
        through the SOCKS5 proxy to google.com/generate_204
        """
        try:
            # Create opener with SOCKS5 proxy
            opener = urllib.request.build_opener(self.proxy_handler)

            # Create SSL context to avoid certificate verification issues
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE

            # Install the opener
            urllib.request.install_opener(opener)

            # Make the request
            req = urllib.request.Request(
                self.health_check_url,
                headers={"User-Agent": "SSH-Tunnel-Health-Check/1.0"},
            )

            with urllib.request.urlopen(
                req, timeout=self.health_check_timeout, context=ssl_context
            ) as response:
                # Google's generate_204 returns 204 No Content on success
                if response.status == 204:
                    logger.debug("HTTPS health check passed (204 No Content)")
                    return True
                else:
                    logger.warning(
                        f"Health check returned unexpected status: {response.status}"
                    )
                    return False

        except urllib.error.HTTPError as e:
            # Google's generate_204 should return 204, but other status codes might indicate issues
            if e.code == 204:
                logger.debug("HTTPS health check passed (204 No Content)")
                return True
            else:
                logger.warning(f"Health check HTTP error: {e.code} {e.reason}")
                return False

        except urllib.error.URLError as e:
            logger.warning(f"Health check URL error: {e.reason}")
            return False

        except Exception as e:
            logger.warning(f"Health check failed: {e}")
            return False

    def stop_ssh_tunnel(self):
        """Stop the SSH tunnel process"""
        if self.ssh_process and self.ssh_process.poll() is None:
            logger.info("Stopping SSH tunnel")
            try:
                # Send SIGTERM first
                self.ssh_process.terminate()
                time.sleep(2)

                # Force kill if still running
                if self.ssh_process.poll() is None:
                    self.ssh_process.kill()
                    self.ssh_process.wait()

            except Exception as e:
                logger.error(f"Error stopping SSH tunnel: {e}")

    def health_check_loop(self):
        """Main health check loop"""
        while self.running:
            try:
                if self.check_tunnel_health():
                    self.consecutive_failures = 0
                    logger.debug("Health check passed")
                else:
                    self.consecutive_failures += 1
                    logger.warning(
                        f"Health check failed ({self.consecutive_failures}/{self.max_failures})"
                    )

                    if self.consecutive_failures >= self.max_failures:
                        logger.error(
                            "Maximum consecutive failures reached. Restarting tunnel..."
                        )
                        self.restart_tunnel()

            except Exception as e:
                logger.error(f"Error in health check loop: {e}")
                self.consecutive_failures += 1

            time.sleep(self.check_interval)

    def restart_tunnel(self):
        """Restart the SSH tunnel"""
        self.stop_ssh_tunnel()
        self.consecutive_failures = 0

        if self.start_ssh_tunnel():
            logger.info("Tunnel restarted successfully")
        else:
            logger.error("Failed to restart tunnel")

    def start(self):
        """Start the tunnel manager"""
        logger.info("Starting SSH Tunnel Manager")
        self.running = True

        # Start the SSH tunnel
        if not self.start_ssh_tunnel():
            logger.error("Failed to start initial SSH tunnel")
            return False

        # Start health check thread
        self.health_check_thread = threading.Thread(
            target=self.health_check_loop, daemon=True
        )
        self.health_check_thread.start()

        logger.info(
            f"Tunnel manager started. SOCKS5 proxy available on port {self.socks_port}"
        )
        logger.info(f"Health checks will test: {self.health_check_url}")
        return True

    def stop(self):
        """Stop the tunnel manager"""
        logger.info("Stopping SSH Tunnel Manager")
        self.running = False

        if self.health_check_thread and self.health_check_thread.is_alive():
            self.health_check_thread.join(timeout=5)

        self.stop_ssh_tunnel()
        logger.info("SSH Tunnel Manager stopped")


def signal_handler(signum, frame, tunnel_manager):
    """Handle shutdown signals"""
    logger.info(f"Received signal {signum}, shutting down...")
    tunnel_manager.stop()
    sys.exit(0)


def main():
    """Main function with example configuration"""
    # Configuration - Modify these values for your setup
    config = {
        "ssh_host": "",  # Replace with your SSH server
        "ssh_user": "",  # Replace with your SSH username
        "ssh_port": 22,
        "socks_port": 8080,
        "check_interval": 10,  # 10 seconds between checks
        "max_failures": 3,  # Restart after 3 consecutive failures
        "ssh_key_path": None,  # Optional: path to SSH private key
        "health_check_url": "https://www.google.com/generate_204",
        "health_check_timeout": 10,  # 10 second timeout for HTTPS checks
    }

    # Create tunnel manager
    tunnel_manager = SSHTunnelManager(**config)

    # Set up signal handlers for graceful shutdown
    signal.signal(signal.SIGINT, lambda s, f: signal_handler(s, f, tunnel_manager))
    signal.signal(signal.SIGTERM, lambda s, f: signal_handler(s, f, tunnel_manager))

    try:
        # Start the tunnel manager
        if tunnel_manager.start():
            # Keep main thread alive
            while True:
                time.sleep(1)
        else:
            sys.exit(1)

    except KeyboardInterrupt:
        logger.info("Keyboard interrupt received, shutting down...")
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
    finally:
        tunnel_manager.stop()


if __name__ == "__main__":
    main()
