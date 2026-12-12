"""certlog: parse and reconcile the AD CS certification authority database.

The CA database is an ESE (Extensible Storage Engine) file at
``C:\\Windows\\System32\\CertLog\\<CA>.edb``. This package reads a copy of it
(read-only), parses the issued certificates, and joins the database against
the CA and domain controller event logs.
"""

__version__ = "0.1.0"
