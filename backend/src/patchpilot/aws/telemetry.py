import json
import logging
import os
import time
from datetime import datetime, timezone
import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger("patchpilot.telemetry")

DEFAULT_LOG_GROUP = os.getenv("PATCHPILOT_CW_LOG_GROUP", "/patchpilot/runs")
DEFAULT_REGION = os.getenv("AWS_REGION", "us-east-1")
CW_NAMESPACE = "PatchPilot"


class TelemetryEmitter:
    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        self.enabled = os.getenv("PATCHPILOT_ENABLE_CLOUDWATCH", "false").lower() == "true"
        self.mode = "LOCAL_STRUCTURED_LOG"
        self.log_group = DEFAULT_LOG_GROUP
        self.log_stream = f"run/{run_id}"
        self._logs_client = None
        self._cw_client = None

        if self.enabled:
            cfg = Config(connect_timeout=5, read_timeout=10, retries={"max_attempts": 2})
            try:
                self._logs_client = boto3.client("logs", region_name=DEFAULT_REGION, config=cfg)
                self._cw_client = boto3.client("cloudwatch", region_name=DEFAULT_REGION, config=cfg)
                self._ensure_log_stream()
                self.mode = "AWS_CLOUDWATCH"
            except (BotoCoreError, ClientError) as exc:
                logger.warning("CloudWatch init failed; falling back to local logs: %s", exc)
                self.enabled = False
                self.mode = "LOCAL_STRUCTURED_LOG"

    def _ensure_log_stream(self) -> None:
        assert self._logs_client is not None
        try:
            self._logs_client.create_log_group(logGroupName=self.log_group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceAlreadyExistsException":
                raise
        try:
            self._logs_client.create_log_stream(
                logGroupName=self.log_group, logStreamName=self.log_stream
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceAlreadyExistsException":
                raise

    def emit_event(self, stage: str, status: str, **extra: object) -> None:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "run_id": self.run_id,
            "stage": stage,
            "status": status,
            **extra,
        }
        serialized = json.dumps(payload)
        logger.info(serialized)

        if self.enabled and self._logs_client is not None:
            try:
                self._logs_client.put_log_events(
                    logGroupName=self.log_group,
                    logStreamName=self.log_stream,
                    logEvents=[
                        {
                            "timestamp": int(time.time() * 1000),
                            "message": serialized,
                        }
                    ],
                )
            except (BotoCoreError, ClientError) as exc:
                logger.warning("CloudWatch put_log_events failed: %s", exc)

    def emit_run_metrics(self, status: str, duration_ms: int, mode: str) -> None:
        if not (self.enabled and self._cw_client is not None):
            return
        metric_data = [
            {
                "MetricName": "RunDurationMs",
                "Dimensions": [{"Name": "Mode", "Value": mode}],
                "Value": float(duration_ms),
                "Unit": "Milliseconds",
            },
            {
                "MetricName": "RunOutcome",
                "Dimensions": [
                    {"Name": "Status", "Value": status},
                    {"Name": "Mode", "Value": mode},
                ],
                "Value": 1.0,
                "Unit": "Count",
            },
        ]
        try:
            self._cw_client.put_metric_data(Namespace=CW_NAMESPACE, MetricData=metric_data)
        except (BotoCoreError, ClientError) as exc:
            logger.warning("CloudWatch put_metric_data failed: %s", exc)
