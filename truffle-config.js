module.exports = {
    contracts_directory: "./backend/blockchain/contracts",
    contracts_build_directory: "./backend/blockchain/build/contracts",
    networks: {
      development: {
        host: "127.0.0.1",
        port: 7545,
        network_id: "*"
      }
    },
    compilers: {
      solc: {
        version: "0.8.0" // Must match your pragma solidity version
      }
    }
  };