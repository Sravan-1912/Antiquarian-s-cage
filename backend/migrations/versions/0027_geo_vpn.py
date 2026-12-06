"""Add device_locations.vpn_suspected — flags IP-derived positions that look like a VPN/proxy/Tor/hosting exit."""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("device_locations",
                  sa.Column("vpn_suspected", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("device_locations", "vpn_suspected")
