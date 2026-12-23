//! Immutable SSTable wire format, block codec, atomic builder, and reader/iterator.

pub mod block;
pub mod builder;
pub mod format;
pub mod reader;

pub use block::{
    append_block_trailer, decode_data_entry, decode_index_entry, verify_block_trailer, Block,
    BlockBuilder,
};
pub use builder::SstBuilder;
pub use format::{
    sst_file_name, sst_tmp_file_name, BlockHandle, Footer, SstMeta, BLOCK_HANDLE_SIZE,
    COMPRESSION_NONE, SST_BLOCK_TRAILER_SIZE, SST_FOOTER_SIZE, SST_FORMAT_VERSION, SST_MAGIC,
    SST_MIN_DATA_OR_INDEX_BLOCK_SIZE, SST_MIN_FILTER_BLOCK_SIZE,
};
pub use reader::{SstIterator, SstReader};
