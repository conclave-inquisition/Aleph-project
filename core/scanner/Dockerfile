# 빌드: 저장소 루트에서  docker build -f core/scanner/Dockerfile -t commissar-scanner:0.4 .
# 검사 도구는 서비스와 다른 가상 환경에 둔다. Semgrep 이 끌고 오는 패키지가 서비스의 버전을 바꾸지 않게.
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/srv HOME=/tmp
WORKDIR /srv
COPY core/scanner/requirements.txt core/scanner/requirements.txt
RUN pip install --no-cache-dir -r core/scanner/requirements.txt \
    && useradd -r -u 10001 -d /tmp -M -s /usr/sbin/nologin scanner
COPY modules/p1/requirements-tools.txt modules/p1/requirements-tools.txt
RUN python -m venv /opt/tools \
    && /opt/tools/bin/pip install --no-cache-dir -r modules/p1/requirements-tools.txt \
    && ln -s /opt/tools/bin/semgrep /opt/tools/bin/ruff /usr/local/bin/
COPY contracts/ contracts/
COPY core/__init__.py core/__init__.py
COPY core/app/__init__.py core/app/__init__.py
COPY core/app/bundle.py core/app/bundle.py
COPY core/scanner/ core/scanner/
COPY modules/ modules/
USER scanner
EXPOSE 8090
CMD ["uvicorn", "core.scanner.service:create_app", "--factory", "--host", "0.0.0.0", "--port", "8090", "--no-server-header"]
# END OF Dockerfile
