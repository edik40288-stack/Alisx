from alisx.corpus.request_canonicalizer import canonicalize_request


def test_triage_bucket_is_preserved_after_canonicalization_for_noise_and_business():
    noise = canonicalize_request({"id":"n","method":"GET","url":"https://x.local/v1/traces","resource_type":"xhr"}).to_dict()
    business = canonicalize_request({"id":"b","method":"POST","url":"https://x.local/api/orders/123/approve","body":{"approve": True},"resource_type":"xhr"}).to_dict()

    assert noise["triage_bucket"] == "DROP"
    assert noise["noise"] is True
    assert business["triage_bucket"] == "KEEP"
    assert business["noise"] is False
    assert isinstance(business["triage"], dict)

