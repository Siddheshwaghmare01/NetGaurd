
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract AnomalyRegistry {
    struct Anomaly {
        uint256 timestamp;
        string sourceIp;
        string destinationIp;
        string anomalyType;
        uint256 severity;
        string details;
    }
    
    Anomaly[] public anomalies;
    address public owner;
    
    event AnomalyLogged(
        uint256 indexed id,
        uint256 timestamp,
        string sourceIp,
        string destinationIp,
        string anomalyType,
        uint256 severity
    );
    
    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner can call this function");
        _;
    }
    
    constructor() {
        owner = msg.sender;
    }
    
    function logAnomaly(
        string memory _sourceIp,
        string memory _destinationIp,
        string memory _anomalyType,
        uint256 _severity,
        string memory _details
    ) public onlyOwner returns (uint256) {
        uint256 id = anomalies.length;
        anomalies.push(Anomaly({
            timestamp: block.timestamp,
            sourceIp: _sourceIp,
            destinationIp: _destinationIp,
            anomalyType: _anomalyType,
            severity: _severity,
            details: _details
        }));
        
        emit AnomalyLogged(id, block.timestamp, _sourceIp, _destinationIp, _anomalyType, _severity);
        return id;
    }
    
    function getAnomalyCount() public view returns (uint256) {
        return anomalies.length;
    }
    
    function getAnomaly(uint256 _id) public view returns (
        uint256 timestamp,
        string memory sourceIp,
        string memory destinationIp,
        string memory anomalyType,
        uint256 severity,
        string memory details
    ) {
        require(_id < anomalies.length, "Invalid anomaly ID");
        Anomaly memory anomaly = anomalies[_id];
        return (
            anomaly.timestamp,
            anomaly.sourceIp,
            anomaly.destinationIp,
            anomaly.anomalyType,
            anomaly.severity,
            anomaly.details
        );
    }
}