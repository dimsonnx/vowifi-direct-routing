"""Public ePDG discovery names. Addresses are resolved, never guessed.

Only these four Russian operators were resolved and reached in the case study.
An MVNO's MNC is not sufficient evidence of a separately operated ePDG.
"""

CARRIERS = {
    "megafon": {"name": "МегаФон", "mcc": "250", "mnc": "002"},
    "t2": {"name": "t2 / российский Tele2", "mcc": "250", "mnc": "020"},
    "mts": {"name": "МТС", "mcc": "250", "mnc": "001"},
    "beeline": {"name": "Билайн", "mcc": "250", "mnc": "099"},
}


def discovery_name(carrier):
    item = CARRIERS[carrier]
    return f"epdg.epc.mnc{item['mnc']}.mcc{item['mcc']}.pub.3gppnetwork.org"
