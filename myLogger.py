'''
Forensics logger for the SLI-KUBE / KubeSec project.

Every instrumented method calls getForensicsLogger() and writes an audit
record to forensics.log. Each record carries a timestamp, the module,
the function name, and the line number, so that after a run we can
reconstruct what the tool did, which files it touched, and where it failed.

Rule followed throughout: NEVER log secret values (passwords, tokens,
usernames found in manifests). Only log counts, key names, and file paths.
'''
import logging
import os

LOG_FILE_NAME = os.environ.get('SLIKUBE_FORENSICS_LOG', 'forensics.log')
LOGGER_NAME   = 'slikube-forensics'
LOG_FORMAT    = '%(asctime)s | %(levelname)s | %(module)s.%(funcName)s:%(lineno)d | %(message)s'


def getForensicsLogger():
    logger = logging.getLogger(LOGGER_NAME)
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        file_handler = logging.FileHandler(LOG_FILE_NAME, mode='a', encoding='utf-8')
        file_handler.setFormatter(logging.Formatter(LOG_FORMAT))
        logger.addHandler(file_handler)
        logger.propagate = False
    return logger
