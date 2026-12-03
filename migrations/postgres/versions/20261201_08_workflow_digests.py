"""Record a digest for comparison without storing workflow source."""

from alembic import op

revision = "20261201_08"
down_revision = "20261130_07"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("ALTER TABLE zerovant.workflows ADD COLUMN content_digest text")


def downgrade():
    op.execute("ALTER TABLE zerovant.workflows DROP COLUMN content_digest")
