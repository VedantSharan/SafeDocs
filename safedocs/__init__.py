from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, g, request
from sqlalchemy.exc import SQLAlchemyError

# Load .env from the repository root (one level above this package).
env_path = Path(__file__).resolve().parent.parent / ".env"
load_dotenv(env_path)

from safedocs.audit import ensure_audit_file
from safedocs.config import Config
from safedocs.database import get_missing_project_tables, init_core_schema, seed_default_admin
from safedocs.routes import bp


def create_app() -> Flask:
	app = Flask(__name__, template_folder="templates")
	app.config.from_object(Config)

	Path(app.config["AUDIT_LOG_PATH"]).parent.mkdir(parents=True, exist_ok=True)
	app.config["DB_READY"] = True

	with app.app_context():
		ensure_audit_file()
		try:
			init_core_schema()
			seed_default_admin()

			missing_tables = get_missing_project_tables()
			if missing_tables:
				app.logger.warning(
					"Tenant tables are missing; run scripts/seed_demo.py to create them. Missing: %s",
					", ".join(missing_tables),
				)
		except SQLAlchemyError as exc:
			app.config["DB_READY"] = False
			app.logger.warning(
				"Database initialization is unavailable. Start MySQL and retry. Details: %s",
				exc,
			)

	app.register_blueprint(bp)

	@app.after_request
	def set_security_headers(response):
		# Pages carry inline scripts/styles, so no CSP yet; these are the cheap wins.
		response.headers.setdefault("X-Content-Type-Options", "nosniff")
		response.headers.setdefault("X-Frame-Options", "DENY")
		response.headers.setdefault("Referrer-Policy", "same-origin")
		if request.path != "/api/health":
			response.headers.setdefault("Cache-Control", "no-store")
		return response

	@app.teardown_request
	def close_request_session(exception=None):
		db_session = getattr(g, "db_session", None)
		if db_session is not None:
			if exception is not None:
				db_session.rollback()
			db_session.close()
			g.db_session = None

		control_session = getattr(g, "control_session", None)
		if control_session is not None:
			if exception is not None:
				control_session.rollback()
			control_session.close()
			g.control_session = None

	return app
