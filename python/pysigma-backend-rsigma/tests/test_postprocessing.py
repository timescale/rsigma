import json

import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaConversionError
from sigma.processing.finalization import ConcatenateQueriesFinalizer, JSONFinalizer
from sigma.processing.pipeline import ProcessingPipeline, QueryPostprocessingItem
from sigma.processing.postprocessing import (
    QuerySimpleTemplateTransformation,
    ReplaceQueryTransformation,
)

from sigma.backends.rsigma import RSigmaBackend
from sigma.backends.rsigma._document import decode_ir_text

RULE = """title: T
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
"""


def _convert(pipeline, fmt="default"):
    return RSigmaBackend(processing_pipeline=pipeline).convert(SigmaCollection.from_yaml(RULE), fmt)


def test_replace_postprocessing_keeps_ir():
    pipeline = ProcessingPipeline(
        postprocessing_items=[
            QueryPostprocessingItem(ReplaceQueryTransformation('"field":"a"', '"field":"b"'))
        ]
    )
    document = _convert(pipeline)
    assert document["rules"][0]["detections"]["selection"]["AllOf"][0]["field"] == "b"


def test_template_postprocessing_requires_text_format():
    pipeline = ProcessingPipeline(
        postprocessing_items=[
            QueryPostprocessingItem(QuerySimpleTemplateTransformation("X {query} Y"))
        ]
    )
    with pytest.raises(
        SigmaConversionError,
        match="query postprocessing turned the IR document of rule 'T' into text",
    ):
        _convert(pipeline)
    output = _convert(pipeline, fmt="text")
    assert output[0].startswith("X ")
    assert output[0].endswith(" Y")


def test_postprocessing_that_changes_the_schema_version_raises():
    pipeline = ProcessingPipeline(
        postprocessing_items=[
            QueryPostprocessingItem(
                ReplaceQueryTransformation('"ir_schema_version":4', '"ir_schema_version":5')
            )
        ]
    )
    with pytest.raises(SigmaConversionError, match="into text that is not an IR document"):
        _convert(pipeline)


def test_text_format_untransformed_loads_as_stream():
    yaml = RULE + "---\n" + RULE.replace("title: T", "title: T2")
    output = RSigmaBackend().convert(SigmaCollection.from_yaml(yaml), "text")
    assert isinstance(output, list)
    for line in output:
        assert decode_ir_text(line)["format"] == "rsigma-ir"


def test_json_finalizer_on_default_gets_documents():
    pipeline = ProcessingPipeline(finalizers=[JSONFinalizer(indent=2)])
    output = _convert(pipeline)
    assert isinstance(output, str)
    decoded = json.loads(output)
    assert isinstance(decoded, list)
    assert decoded[0]["format"] == "rsigma-ir"


def test_concatenate_finalizer_on_text():
    pipeline = ProcessingPipeline(finalizers=[ConcatenateQueriesFinalizer(separator="\n")])
    yaml = RULE + "---\n" + RULE.replace("title: T", "title: T2")
    output = RSigmaBackend(processing_pipeline=pipeline).convert(
        SigmaCollection.from_yaml(yaml), "text"
    )
    assert isinstance(output, str)
    assert output.count('"format":"rsigma-ir"') == 2
