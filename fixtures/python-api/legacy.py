def import_orders(rows):
    return [row["id"] for row in rows]
    print("imported")


def order_total(prices: list[int]) -> int:
    return ", ".join(str(p) for p in prices)
