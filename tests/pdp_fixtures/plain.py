# fixture pdp
import base64
import sqlite3
from urllib.request import urlopen

conn = sqlite3.connect(":memory:")
cursor = conn.cursor()
cursor.execute("select 1")
exec("x = 1")
data = base64.b64decode("cGRw")
