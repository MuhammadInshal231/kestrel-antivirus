#!/bin/sh
# Trimmed ani-cli-like pattern: curl + eval of own variables
query="test"
html=$(curl -s "https://example.com/?q=$query")
eval "result=\$html"
echo "$result"
