//! The suite on both servers of this repository.
mod on_refserver {
    use sl_sim::refserver::RefServer;
    sl_sim::suite_on!(RefServer);
}
mod on_gateway {
    use sl_sim::gateway::SimGateway;
    sl_sim::suite_on!(SimGateway);
}
