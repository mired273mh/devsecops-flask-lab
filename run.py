from flask import Flask
from app import create_app

app: Flask = create_app()

if __name__ == "__main__":
    # [VULN-03] Flask Debug Mode đang bật và bind mọi interface 0.0.0.0 (CWE-489 / CWE-94)
    app.run(host="0.0.0.0", port=5000, debug=True)
