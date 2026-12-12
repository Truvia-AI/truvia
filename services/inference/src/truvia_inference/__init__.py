"""Truvia inference service: hosts verification detectors behind the v1 HTTP contract.

No detectors exist yet. The service reports an empty detector list and answers
``detector_not_found`` for every analysis request (docs/architecture.md section 4.2).
"""

from importlib.metadata import version

SERVICE_NAME = "inference"
__version__ = version("truvia-inference")
