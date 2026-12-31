# 빌드: 저장소 루트에서  docker build -f core/scanner/Dockerfile -t commissar-scanner:0.4 .
# 이 이미지에는 검사 도구를 넣지 않는다. 도구와 버전 고정은 P1 이 이 파일에 추가한다.
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/srv HOME=/tmp
WORKDIR /srv
COPY core/scanner/requirements.txt core/scanner/requirements.txt
RUN pip install --no-cache-dir -r core/scanner/requirements.txt \
    && useradd -r -u 10001 -d /tmp -M -s /usr/sbin/nologin scanner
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
