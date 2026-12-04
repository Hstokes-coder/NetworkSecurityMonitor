"""Upload handler that enforces MAX_LOG_UPLOAD_SIZE while the request streams in.

Django's default handlers write large uploads to a temporary file before any
view code runs. This handler sits first in FILE_UPLOAD_HANDLERS and stops
receiving a file as soon as it exceeds the limit; the remainder of the
oversized file is read and discarded rather than buffered or written to disk. The view reads
`request.upload_too_large` to show a clear error.

A reverse-proxy body-size limit (e.g. nginx `client_max_body_size`) should
still be configured in production as the outer layer of defense.
"""

from django.conf import settings
from django.core.files.uploadhandler import FileUploadHandler, SkipFile


class SizeLimitedUploadHandler(FileUploadHandler):
    def new_file(self, *args, **kwargs):
        super().new_file(*args, **kwargs)
        self.received = 0

    def receive_data_chunk(self, raw_data, start):
        self.received += len(raw_data)
        if self.received > settings.MAX_LOG_UPLOAD_SIZE:
            if self.request is not None:
                self.request.upload_too_large = True
            raise SkipFile()  # discards the file in every handler in the chain
        return raw_data  # pass the chunk on to the next handler

    def file_complete(self, file_size):
        return None  # let the next handler build the UploadedFile
