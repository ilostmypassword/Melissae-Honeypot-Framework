FROM melissae-tests-api

USER root
RUN pip install --no-cache-dir pytest==9.2.0 requests
USER apiuser

WORKDIR /repo/tests
ENTRYPOINT ["python", "-m", "pytest"]
