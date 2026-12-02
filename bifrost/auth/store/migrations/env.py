from alembic import context

from bifrost.auth.store.db import meta

context.configure(connection=context.config.attributes["connection"], target_metadata=meta)
context.run_migrations()
