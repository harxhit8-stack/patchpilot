from decimal import Decimal
from app.pricing import calculate_bulk_total


def test_tier_boundary_ten_units():
    # 10 units at $10.00 should receive 10% discount -> $90.00
    assert calculate_bulk_total(Decimal("10.00"), 10) == Decimal("90.00")
