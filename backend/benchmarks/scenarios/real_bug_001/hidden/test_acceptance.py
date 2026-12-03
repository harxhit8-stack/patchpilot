from decimal import Decimal
import pytest
from app.pricing import calculate_bulk_total


@pytest.mark.parametrize(
    "unit_price,quantity,expected",
    [
        (Decimal("10.00"), 1, Decimal("10.00")),     # Qty 1: 0% discount
        (Decimal("12.50"), 9, Decimal("112.50")),    # Qty 9: 0% discount
        (Decimal("10.00"), 10, Decimal("90.00")),    # Qty 10: 10% discount
        (Decimal("10.00"), 49, Decimal("441.00")),   # Qty 49: 10% discount
        (Decimal("10.00"), 50, Decimal("400.00")),   # Qty 50: 20% discount
        (Decimal("10.00"), 51, Decimal("408.00")),   # Qty 51: 20% discount
        (Decimal("0.00"), 25, Decimal("0.00")),      # Zero unit price
        (Decimal("1.005"), 10, Decimal("9.05")),     # Decimal ROUND_HALF_UP
    ],
)
def test_bulk_pricing_tiers_and_rounding(unit_price, quantity, expected):
    assert calculate_bulk_total(unit_price, quantity) == expected


@pytest.mark.parametrize(
    "unit_price,quantity",
    [
        (Decimal("10.00"), 0),       # Zero quantity
        (Decimal("10.00"), -5),      # Negative quantity
        (Decimal("-1.00"), 10),      # Negative unit price
    ],
)
def test_invalid_inputs_raise_value_error(unit_price, quantity):
    with pytest.raises(ValueError):
        calculate_bulk_total(unit_price, quantity)
