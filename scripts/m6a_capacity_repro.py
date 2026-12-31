"""Synthetic, in-memory SQLite progress measurement. No database files."""
import ast
from pathlib import Path
import re
import sqlite3

source = (Path(__file__).resolve().parents[1] / "src/storage/schema.hpp").read_text()
db = sqlite3.connect(":memory:")
for name in ("reservations_sql", "principal_index_sql", "document_index_sql"):
    block = re.search(r"inline constexpr char " + name + r"\[\] =\s*(.*?);", source, re.S).group(1)
    db.execute("".join(ast.literal_eval(x) for x in re.findall(r'"(?:[^"\\]|\\.)*"', block)))
db.executemany(
    "INSERT INTO reservations VALUES(?,?,?,?,?,?,?,?,?)",
    ((f"{i:032x}", "local", "agent", f"r{i}", bytes(32), "doc", 1+i%4, 123, bytes(32))
     for i in range(10000)),
)
for limit in (1000, 10000):
    calls = [0]
    def progress():
        calls[0] += 1
        return int(calls[0] > limit)
    db.set_progress_handler(progress, 100)
    try:
        result = db.execute("SELECT state,count(*) FROM reservations GROUP BY state ORDER BY state").fetchall()
    except sqlite3.OperationalError as error:
        result = str(error)
    db.set_progress_handler(None, 0)
    print(f"SQLite {sqlite3.sqlite_version} limit={limit} callbacks={calls[0]} result={result}")
