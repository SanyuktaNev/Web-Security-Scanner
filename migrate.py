from app import app, db
from flask_migrate import Migrate, init, migrate, upgrade

migrate_obj = Migrate(app, db)

with app.app_context():
    init()
    migrate(message="add critical and info columns")
    upgrade()
    print("Migration complete!")