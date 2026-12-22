use sl_server_core::contract::check_store;
use sl_server_core::mem_store::MemStore;

#[test]
fn mem_store_keeps_the_store_contract() {
    check_store(MemStore::new);
}
