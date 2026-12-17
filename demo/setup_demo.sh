#!/bin/sh
# Create the dummy directories used by the demo scripts.
set -e
mkdir -p /tmp/kg_demo/work /tmp/kg_demo/victim
for n in a b c; do echo "important $n" > /tmp/kg_demo/victim/$n.txt; done
chmod -R a+rwX /tmp/kg_demo
echo "demo dirs ready in /tmp/kg_demo"
