"""sipdiag: tell apart the causes of dead air and SIP 488 on WhatsApp/SIP calls.

Data flows one way:  source  --adapter-->  CallRecord (record.py)  --rules-->  verdict
Rules only ever read a CallRecord, so a new data source means a new adapter, not new rules.
"""
__version__ = "0.2.0"
