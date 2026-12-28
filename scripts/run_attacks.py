"""CLI script to execute all three mandatory attacks against AgentNexus AI."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from app.attacks.simulator import run_all_attacks  # noqa: E402
from app.database import SessionLocal, init_db  # noqa: E402
from app.services.seed import seed_database  # noqa: E402


async def main() -> None:
    init_db()
    db = SessionLocal()
    try:
        seed_database(db, include_historical_tasks=True)
        summary = await run_all_attacks(db)
        print(json.dumps(summary, indent=2, default=str))
        if summary["breached"] > 0:
            sys.exit(1)
    finally:
        db.close()


if __name__ == "__main__":
    asyncio.run(main())
