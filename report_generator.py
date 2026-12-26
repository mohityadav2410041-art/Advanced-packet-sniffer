
import csv
from pathlib import Path

from database import get_connection
from config import REPORT_DIR


def export_reports(db_path=None, output_dir=REPORT_DIR):

    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    connection = (
        get_connection(db_path)
        if db_path is not None
        else get_connection()
    )

    with connection as conn:

        for table in ("packets", "alerts"):

            rows = conn.execute(
                f"SELECT * FROM {table} ORDER BY id"
            ).fetchall()

            destination = output / f"{table}_report.csv"

            with destination.open(
                "w",
                newline="",
                encoding="utf-8"
            ) as handle:

                writer = csv.writer(handle)

                if rows:
                    writer.writerow(rows[0].keys())
                    writer.writerows([tuple(row) for row in rows])

                else:
                    cursor = conn.execute(
                        f"SELECT * FROM {table} LIMIT 0"
                    )
                    writer.writerow(
                        [column[0] for column in cursor.description]
                    )

    return output
