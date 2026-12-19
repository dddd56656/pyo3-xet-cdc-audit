pub mod core;

#[cfg(feature = "extension-module")]
mod py_bindings {
    use pyo3::exceptions::{PyFileNotFoundError, PyOSError, PyValueError};
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyList};

    use crate::core::{
        self, AuditError, AuditModeSummary, ChunkInfo, CompareModeStats, DEFAULT_AVG_SIZE,
        DEFAULT_MAX_FILE_BYTES, DEFAULT_MAX_SIZE, DEFAULT_MIN_SIZE,
    };

    fn map_err(err: AuditError) -> PyErr {
        match err {
            AuditError::NotFound(msg) => PyFileNotFoundError::new_err(msg),
            AuditError::InvalidParams(msg) | AuditError::FileTooLarge(msg) => {
                PyValueError::new_err(msg)
            }
            AuditError::Io(msg) => PyOSError::new_err(msg),
        }
    }

    fn chunks_to_py<'py>(py: Python<'py>, chunks: Vec<ChunkInfo>) -> PyResult<Bound<'py, PyList>> {
        let list = PyList::empty(py);
        for chunk in chunks {
            let d = PyDict::new(py);
            d.set_item("offset", chunk.offset)?;
            d.set_item("length", chunk.length)?;
            d.set_item("hash", chunk.hash)?;
            list.append(d)?;
        }
        Ok(list)
    }

    fn compare_stats_to_py<'py>(
        py: Python<'py>,
        stats: CompareModeStats,
        chunk_size: Option<usize>,
        cdc_bounds: Option<(usize, usize, usize)>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        if let Some(cs) = chunk_size {
            d.set_item("chunk_size", cs)?;
        }
        if let Some((min_s, avg_s, max_s)) = cdc_bounds {
            d.set_item("min_size", min_s)?;
            d.set_item("avg_size", avg_s)?;
            d.set_item("max_size", max_s)?;
        }
        d.set_item("old_bytes", stats.old_bytes)?;
        d.set_item("new_bytes", stats.new_bytes)?;
        d.set_item("old_chunks", stats.old_chunks)?;
        d.set_item("new_chunks", stats.new_chunks)?;
        d.set_item("unique_bytes_union", stats.unique_bytes_union)?;
        d.set_item("shared_bytes", stats.shared_bytes)?;
        d.set_item("delta_bytes", stats.delta_bytes)?;
        d.set_item("dedup_ratio", stats.dedup_ratio)?;
        Ok(d)
    }

    fn audit_summary_to_py<'py>(
        py: Python<'py>,
        summary: AuditModeSummary,
    ) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        d.set_item("unique_bytes", summary.unique_bytes)?;
        d.set_item("duplicate_bytes", summary.duplicate_bytes)?;
        d.set_item("dedup_ratio", summary.dedup_ratio)?;
        d.set_item("unique_chunks", summary.unique_chunks)?;
        d.set_item("shared_chunks", summary.shared_chunks)?;
        Ok(d)
    }

    #[pyfunction]
    #[pyo3(signature = (data, min_size=DEFAULT_MIN_SIZE, avg_size=DEFAULT_AVG_SIZE, max_size=DEFAULT_MAX_SIZE))]
    fn chunk_bytes<'py>(
        py: Python<'py>,
        data: &[u8],
        min_size: usize,
        avg_size: usize,
        max_size: usize,
    ) -> PyResult<Bound<'py, PyList>> {
        let chunks = py
            .allow_threads(|| core::chunk_bytes(data, min_size, avg_size, max_size))
            .map_err(map_err)?;
        chunks_to_py(py, chunks)
    }

    #[pyfunction]
    #[pyo3(signature = (path, min_size=DEFAULT_MIN_SIZE, avg_size=DEFAULT_AVG_SIZE, max_size=DEFAULT_MAX_SIZE, max_file_bytes=DEFAULT_MAX_FILE_BYTES))]
    fn chunk_file<'py>(
        py: Python<'py>,
        path: &str,
        min_size: usize,
        avg_size: usize,
        max_size: usize,
        max_file_bytes: u64,
    ) -> PyResult<Bound<'py, PyList>> {
        let chunks = py
            .allow_threads(|| core::chunk_file(path, min_size, avg_size, max_size, max_file_bytes))
            .map_err(map_err)?;
        chunks_to_py(py, chunks)
    }

    #[pyfunction]
    #[pyo3(signature = (data, chunk_size=DEFAULT_AVG_SIZE))]
    fn fixed_chunk_bytes<'py>(
        py: Python<'py>,
        data: &[u8],
        chunk_size: usize,
    ) -> PyResult<Bound<'py, PyList>> {
        let chunks = py
            .allow_threads(|| core::fixed_chunk_bytes(data, chunk_size))
            .map_err(map_err)?;
        chunks_to_py(py, chunks)
    }

    #[pyfunction]
    #[pyo3(signature = (old_data, new_data, min_size=DEFAULT_MIN_SIZE, avg_size=DEFAULT_AVG_SIZE, max_size=DEFAULT_MAX_SIZE))]
    fn compare_dedup<'py>(
        py: Python<'py>,
        old_data: &[u8],
        new_data: &[u8],
        min_size: usize,
        avg_size: usize,
        max_size: usize,
    ) -> PyResult<Bound<'py, PyDict>> {
        let report = py
            .allow_threads(|| core::compare_dedup(old_data, new_data, min_size, avg_size, max_size))
            .map_err(map_err)?;
        let out = PyDict::new(py);
        out.set_item(
            "fixed",
            compare_stats_to_py(py, report.fixed, Some(report.fixed_chunk_size), None)?,
        )?;
        out.set_item(
            "fastcdc",
            compare_stats_to_py(
                py,
                report.fastcdc,
                None,
                Some((report.min_size, report.avg_size, report.max_size)),
            )?,
        )?;
        out.set_item("delta_reduction_bytes", report.delta_reduction_bytes)?;
        out.set_item("delta_reduction_ratio", report.delta_reduction_ratio)?;
        Ok(out)
    }

    #[pyfunction]
    #[pyo3(signature = (paths, min_size=DEFAULT_MIN_SIZE, avg_size=DEFAULT_AVG_SIZE, max_size=DEFAULT_MAX_SIZE, max_file_bytes=DEFAULT_MAX_FILE_BYTES))]
    fn audit_files<'py>(
        py: Python<'py>,
        paths: Vec<String>,
        min_size: usize,
        avg_size: usize,
        max_size: usize,
        max_file_bytes: u64,
    ) -> PyResult<Bound<'py, PyDict>> {
        let report = py
            .allow_threads(|| {
                core::audit_files(&paths, min_size, avg_size, max_size, max_file_bytes)
            })
            .map_err(map_err)?;
        let out = PyDict::new(py);
        out.set_item("file_count", report.file_count)?;
        out.set_item("total_bytes", report.total_bytes)?;
        out.set_item("fixed_chunk_size", report.fixed_chunk_size)?;
        out.set_item("min_size", report.min_size)?;
        out.set_item("avg_size", report.avg_size)?;
        out.set_item("max_size", report.max_size)?;

        let per_file = PyList::empty(py);
        for item in report.per_file {
            let d = PyDict::new(py);
            d.set_item("path", item.path)?;
            d.set_item("size_bytes", item.size_bytes)?;
            d.set_item("fixed_chunks", item.fixed_chunks)?;
            d.set_item("fastcdc_chunks", item.fastcdc_chunks)?;
            per_file.append(d)?;
        }
        out.set_item("per_file", per_file)?;
        out.set_item("fixed", audit_summary_to_py(py, report.fixed)?)?;
        out.set_item("fastcdc", audit_summary_to_py(py, report.fastcdc)?)?;
        out.set_item("cdc_extra_savings_bytes", report.cdc_extra_savings_bytes)?;
        Ok(out)
    }

    #[pymodule]
    fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(chunk_bytes, m)?)?;
        m.add_function(wrap_pyfunction!(chunk_file, m)?)?;
        m.add_function(wrap_pyfunction!(fixed_chunk_bytes, m)?)?;
        m.add_function(wrap_pyfunction!(compare_dedup, m)?)?;
        m.add_function(wrap_pyfunction!(audit_files, m)?)?;
        Ok(())
    }
}
