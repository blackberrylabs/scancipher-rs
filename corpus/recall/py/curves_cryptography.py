from cryptography.hazmat.primitives.asymmetric import dh, ec, ed25519, x25519


def make_legacy_curve_key():
    return ec.generate_private_key(ec.SECP192R1())


def make_modern_signing_key():
    return ec.generate_private_key(ec.SECP256R1())


def make_device_identity():
    return ed25519.Ed25519PrivateKey.generate()


def make_session_exchange():
    return x25519.X25519PrivateKey.generate()


def make_legacy_dh_params():
    params = dh.generate_parameters(generator=2, key_size=1024)
    return params.generate_private_key()
