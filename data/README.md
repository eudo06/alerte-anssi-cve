# Data directory

This folder may contain a partial or complete extraction of the project archive.

The project source of truth is:

```text
data.zip
```

The ETL script reads the zip archive directly from the project root, so a full
extraction is optional. It also accepts `data_archive/data.zip` for compatibility.
This avoids depending on a slow extraction of more than 78,000 small JSON files.
