#
# SPDX-License-Identifier: Apache-2.0
r"""
=============
XML Formatter
=============

This formatter outputs the issues as XML.

:Example:

.. code-block:: xml

    <?xml version='1.0' encoding='utf-8'?>
    <testsuite name="bandit" tests="1" failures="1" errors="0"
    skipped="0" time="0" timestamp="2026-01-01T00:00:00+00:00"><testcase
    classname="examples.yaml_load" name="B301-blacklist_calls-line-5"
    file="examples/yaml_load.py" line="5" time="0"><properties>
    <property name="Test-ID" value="B301" />
    <property name="Bandit-URL"
    value="https://bandit.readthedocs.io/en/latest/" /></properties>
    <failure message="Use of unsafe yaml load. Allows instantiation of
    arbitrary objects. Consider yaml.safe_load()." type="MEDIUM">Test ID: B301
    Severity: MEDIUM
    Confidence: HIGH
    CWE: CWE-20 (https://cwe.mitre.org/data/definitions/20.html)
    Description: Use of unsafe yaml load. Allows instantiation of
    arbitrary objects. Consider yaml.safe_load().
    Location: examples/yaml_load.py:5</failure></testcase></testsuite>

.. versionadded:: 0.12.0

.. versionchanged:: 1.5.0
    New field `more_info` added to output

.. versionchanged:: 1.7.3
    New field `CWE` added to output

"""
import datetime
import logging
import os
import sys
from xml.etree import ElementTree as ET  # nosec: B405

from bandit.core import docs_utils

LOG = logging.getLogger(__name__)


def report(manager, fileobj, sev_level, conf_level, lines=-1):
    """Prints issues in XML format

    :param manager: the bandit manager object
    :param fileobj: The output file object, which may be sys.stdout
    :param sev_level: Filtering severity level
    :param conf_level: Filtering confidence level
    :param lines: Number of lines to report, -1 for all
    """

    issues = manager.get_issue_list(sev_level=sev_level, conf_level=conf_level)
    root = ET.Element(
        "testsuite",
        name="bandit",
        tests=str(len(issues)),
        failures=str(len(issues)),
        errors="0",
        skipped="0",
        time="0",
        timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
    )

    for issue in issues:
        # JUnit consumers key testcases by (classname, name), so both must
        # identify the finding uniquely: classname is the module-like form
        # of the file path, name carries the test id, test name and line.
        classname = os.path.splitext(issue.fname)[0].replace(os.sep, ".")
        name = "%s-%s-line-%s" % (issue.test_id, issue.test, issue.lineno)
        testcase = ET.SubElement(
            root,
            "testcase",
            classname=classname,
            name=name,
            file=issue.fname,
            line=str(issue.lineno),
            time="0",
        )

        properties = ET.SubElement(testcase, "properties")
        for prop_name, prop_value in (
            ("Test-ID", issue.test_id),
            ("Test-Name", issue.test),
            ("Severity", issue.severity),
            ("Confidence", issue.confidence),
            ("CWE-ID", "CWE-%s" % issue.cwe.id if issue.cwe.id else ""),
            ("CWE-URL", issue.cwe.link()),
            ("Bandit-URL", docs_utils.get_url(issue.test_id)),
        ):
            ET.SubElement(
                properties, "property", name=prop_name, value=str(prop_value)
            )

        text = (
            "Test ID: %s\n"
            "Severity: %s\n"
            "Confidence: %s\n"
            "CWE: %s\n"
            "Description: %s\n"
            "Location: %s:%s"
        ) % (
            issue.test_id,
            issue.severity,
            issue.confidence,
            issue.cwe,
            issue.text,
            issue.fname,
            issue.lineno,
        )
        # A finding is a failed check, not an aborted one, so it is a
        # JUnit "failure", not an "error".
        ET.SubElement(
            testcase,
            "failure",
            type=issue.severity,
            message=issue.text,
        ).text = text

    tree = ET.ElementTree(root)

    if fileobj.name == sys.stdout.name:
        fileobj = sys.stdout.buffer
    elif fileobj.mode == "w":
        fileobj.close()
        fileobj = open(fileobj.name, "wb")

    with fileobj:
        tree.write(fileobj, encoding="utf-8", xml_declaration=True)

    if fileobj.name != sys.stdout.name:
        LOG.info("XML output written to file: %s", fileobj.name)
