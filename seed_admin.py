"""Create the first administrator account after importing the SQL schema."""
from getpass import getpass

from app import create_app
from werkzeug.security import generate_password_hash

app = create_app()
name = input("Administrator name: ").strip()
email = input("Administrator email: ").strip().lower()
password = getpass("Administrator password (8+ characters): ")

if not name or not email or len(password) < 8:
    raise SystemExit("Name, email, and an 8-character password are required.")

connection = None
try:
    connection = __import__("pymysql").connect(
        host=app.config["MYSQL_HOST"], port=app.config["MYSQL_PORT"],
        user=app.config["MYSQL_USER"], password=app.config["MYSQL_PASSWORD"],
        database=app.config["MYSQL_DATABASE"], charset="utf8mb4",
    )
    with connection.cursor() as cursor:
        cursor.execute("INSERT INTO users (name, email, password_hash, role) VALUES (%s, %s, %s, 'admin')",
                       (name, email, generate_password_hash(password)))
    connection.commit()
    print("Administrator account created.")
except Exception as exc:
    if connection:
        connection.rollback()
    print(f"Could not create administrator: {exc}")
finally:
    if connection:
        connection.close()
