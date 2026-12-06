import logsentinel


def test_version():
    assert logsentinel.__version__ == "1.0.0"


def test_import():
    from logsentinel import LogSentinel
    assert LogSentinel is not None


def test_basic_usage():
    from logsentinel import LogSentinel
    ls = LogSentinel(use_ml=False)
    result = ls.analyze("ERROR Connection refused at 192.168.1.1:5432", level="ERROR")
    assert isinstance(result, dict)
    assert "anomaly" in result
    assert result["anomaly"] is True


def test_normal_log():
    from logsentinel import LogSentinel
    ls = LogSentinel(use_ml=False)
    result = ls.analyze("Server started on port 8080", level="INFO")
    assert result["anomaly"] is False


def test_batch():
    from logsentinel import LogSentinel
    ls = LogSentinel(use_ml=False)
    results = ls.analyze_batch(["ERROR crash", "INFO started"])
    assert len(results) == 2
