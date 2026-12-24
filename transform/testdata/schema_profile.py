"""Independent XSD validation and XPath 3.1 evaluation on local test data."""
import json
import sys
import xml.etree.ElementTree as ET

import elementpath
import xmlschema
from elementpath.xpath31 import XPath31Parser

source = json.load(sys.stdin)
schema = xmlschema.XMLSchema(source["schema"], allow="none")
for invalid in source["invalid"]:
    if schema.is_valid(ET.ElementTree(ET.fromstring(invalid))):
        raise AssertionError("invalid input accepted")

doc = ET.ElementTree(ET.fromstring(source["input"]))
schema.validate(doc)


def query(expression):
    return elementpath.select(doc, expression, namespaces={"t": "urn:typed"},
                              schema=schema.xpath_proxy, parser=XPath31Parser)


def lexical(expression):
    try:
        value = query(expression)
    except elementpath.ElementPathError as err:
        if err.code != "err:FOTY0012":
            raise
        return "FOTY0012"
    if isinstance(value, list):
        value, = value
    return str(value).lower() if isinstance(value, bool) else str(value)


# Preserve the peer's result separately. elementpath 5.1.4 reports one
# atom for this nilled token. XDM requires the empty sequence.
print(lexical("count(data(/*/t:note))"))
print("|".join(lexical(expr) for expr in source["expressions"]))
