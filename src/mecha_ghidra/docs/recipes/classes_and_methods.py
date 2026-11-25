"""Classes and namespaces with their methods
Keywords: C++ classes, namespaces, methods of a class, vtable owners.
"""

owners = {}
for function in db.functions:
    if function.namespace:
        owners.setdefault(function.namespace, []).append(function.name)
{name: sorted(methods)[:40] for name, methods in sorted(owners.items())[:80]}
