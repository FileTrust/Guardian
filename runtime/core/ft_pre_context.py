"""Read authenticated funded PRE context without a live-state fallback on RPC failure."""


def _decode(component, value):
    kind = component['type']
    if kind == 'tuple[]':
        nested = dict(component, type='tuple')
        return [_decode(nested, row) for row in value]
    if kind == 'tuple':
        fields = component['components']
        if len(fields) != len(value):
            raise ValueError('PRE context does not match the deployment ABI')
        return {field['name']: _decode(field, item) for field, item in zip(fields, value)}
    return value


def read_pre_context(acl, vault, request_id):
    """Return (new_generation_supported, funded_context_or_none).

    An older deployment ABI is an explicit legacy path. An advertised context
    call that fails must propagate so callers retry; it cannot select live keys.
    """
    abi = getattr(acl, 'abi', None)
    definition = next((item for item in abi or []
                       if isinstance(item, dict) and item.get('type') == 'function'
                       and item.get('name') == 'getPreContext'), None)
    if definition is None:
        return False, None
    value = acl.functions.getPreContext(vault.address, int(request_id)).call()
    context = _decode(definition['outputs'][0], value)
    if not context['exists']:
        return True, None
    shares = context['shares']
    if not (0 < int(context['threshold']) <= len(shares)
            and int(context['epoch']) > 0 and int(context['version']) > 0):
        raise ValueError('Invalid funded PRE context')
    identities = [row['guardian'].lower() for row in shares]
    if len(set(identities)) != len(identities) or any(int(g, 16) == 0 for g in identities):
        raise ValueError('Invalid funded PRE share ownership')
    return True, context


def original_pre_contract(template, acl, vault, context):
    """Follow only the protocol pinned by the authenticated original admission."""
    address = context['protocol']
    original = template if template.address.lower() == address.lower() else template.w3.eth.contract(
        address=address, abi=template.abi)
    if (original.functions.acl().call().lower() != acl.address.lower()
            or original.functions.dataVault().call().lower() != vault.address.lower()):
        raise ValueError('Original PRE deployment bindings differ')
    return original


def read_batch_header(vault, batch_id):
    """Use the existing public header getter; do not fetch later CID history."""
    definition = next(item for item in vault.abi
                      if item.get('type') == 'function' and item.get('name') == 'batches')
    values = vault.functions.batches(int(batch_id)).call()
    fields = definition['outputs']
    if len(fields) != len(values):
        raise ValueError('Batch header does not match the deployment ABI')
    return {field['name']: value for field, value in zip(fields, values)}
