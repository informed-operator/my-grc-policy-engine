import json
import os
from pathlib import Path


def collect_mock_assets() -> dict:
    return {
        "assets": [
            {
                "id": "aws_security_group.example",
                "in_scope": True,
                "baseline_id": "cis-aws-baseline-v1",
                "baseline_approved": False,
                "baseline_reviewed_within_days": 15,
                "config_monitored": True,
                "drift_detected": False,
                "unauthorized_change": False,
            }
        ]
    }


def main() -> None:
    output_path = Path(os.environ.get("OUTPUT_FILE", "aws_input.json"))
    payload = collect_mock_assets()
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(payload['assets'])} mocked AWS asset(s) to {output_path}")


if __name__ == "__main__":
    main()