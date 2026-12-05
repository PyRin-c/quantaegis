# Sign a release manifest

A publisher signs a file containing release information. A user can check the file with the publisher's verification key. Distribute that key through a trusted channel so the user can detect someone replacing both the file and its signature.

After [setting up the Python environment](encrypt.md#setup), run this command from the repository root.

```sh
python docs/examples/sign.py
```

```python
{{#include ../examples/sign.py}}
```

The first verification succeeds. The next call verifies a different version number with the original signature and raises `VerificationError`. The context identifies the intended use of the signature. Both parties must use the same context and exactly the same message bytes. For files, read the content in binary mode to preserve encodings and line endings. [Python API](python.md)
