from decimal import Decimal, ROUND_HALF_UP


def calculate_bulk_total(unit_price: Decimal, quantity: int) -> Decimal:
    """
    Applies tiered bulk discounts:
      - 1 to 9 units: 0% discount
      - 10 to 49 units: 10% discount
      - 50+ units: 20% discount
    Returns total rounded to 2 decimal places (ROUND_HALF_UP).
    """
    if quantity <= 0 or unit_price < Decimal("0"):
        raise ValueError("Quantity must be positive and unit_price non-negative.")

    # BUG: Strict '>' excludes boundary quantities 10 and 50
    if quantity > 50:
        discount = Decimal("0.20")
    elif quantity > 10:
        discount = Decimal("0.10")
    else:
        discount = Decimal("0.00")

    subtotal = unit_price * Decimal(quantity)
    total = subtotal * (Decimal("1.00") - discount)
    return total.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
