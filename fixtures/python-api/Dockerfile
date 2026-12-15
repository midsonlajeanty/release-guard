FROM python:latest
ADD https://example.com/install.sh /tmp/install.sh
RUN curl -sSL https://example.com/setup.sh | sh
COPY . /app
WORKDIR /app
RUN pip install -r requirements.txt
CMD python app.py
