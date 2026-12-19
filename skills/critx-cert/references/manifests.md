# Inventory bindings

A `critx.inventory/1` manifest binds each logical key to its original byte length and SHA-256 digest. Always separate path segments with forward slashes and preserve exact key spelling, including spaces; a missing file affects only its own row without invalidating or hiding the remaining inventory members.
