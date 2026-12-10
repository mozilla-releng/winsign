"""Type aliases shared across winsign modules."""

import os
from collections.abc import Awaitable, Callable
from typing import TypeAlias

#: A filesystem path, as accepted by `open` or `pathlib.Path`.
StrPath: TypeAlias = str | os.PathLike[str]

#: An async function that signs ``digest`` (computed with ``digest_algo``) and
#: returns the signature bytes.
Signer: TypeAlias = Callable[[bytes, str], Awaitable[bytes]]
