// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract EduChainPro {

    // ─── 1. CORE DATA STRUCTURES ─────────────────────────────────────────────

    struct Project {
        uint256 id;
        string name;
        string abstract_;
        bytes32 hashedCID;
        bytes encryptedKey; // The AES Master Key, locked with the Moderator's Public Key
        uint256 parentId;
        string teamNames;   // CHANGED: Now a simple string (e.g., "mem1, mem2, mem3")
        address moderator;
        address senior;
        string rawCID;
    }

    struct AccessRequest {
        uint256 requestId;
        uint256 projectId;
        address juniorRequester;
        string requesterDetails; // e.g., "Roll No: 45, Section B"
        string juniorPublicKey;  // The public key the Junior provides to get the file
        bytes rewrappedKey;      // The AES key, securely re-locked for this specific Junior
        bool isApproved;
        bool exists;
    }

    // ─── 2. STATE VARIABLES & COUNTERS ───────────────────────────────────────

    uint256 public projectCount = 0;
    uint256 public requestCount = 0; // Auto-incrementing Request ID
    address public admin;

    mapping(uint256 => Project) public projects;    //change to private to save gas and public to show the abstract of the project
    mapping(uint256 => AccessRequest) public requests; // Global request queue

    // ─── 3. EVENTS (THE MEGAPHONES) ──────────────────────────────────────────

    event ProjectRegistered(uint256 indexed id, string name, uint256 parentId, string ipfsCID);
    event AccessRequested(uint256 indexed requestId, uint256 indexed projectId, address indexed junior);
    event AccessGranted(uint256 indexed requestId, uint256 indexed projectId, address indexed junior);

    constructor() {
        admin = msg.sender;
    }

    // ─── 4. UPLOADER PHASE (THE SENIOR) ──────────────────────────────────────

    function registerProject(
        string memory _name,
        string memory _abstract,
        bytes32 _hashedCID,
        bytes memory _encryptedKey,
        uint256 _parentId,
        string memory _teamNames, // Clean text listing the team
        address _mod,
        string memory _rawCID
    ) public returns (uint256) {
        projectCount++;

        projects[projectCount] = Project(
            projectCount,
            _name,
            _abstract,
            _hashedCID,
            _encryptedKey,
            _parentId,
            _teamNames,
            _mod,
            msg.sender,
            _rawCID
        );

        emit ProjectRegistered(projectCount, _name, _parentId, _rawCID);
        return projectCount;
    }

    // ─── 5. REQUESTER PHASE (THE JUNIOR) ─────────────────────────────────────

    function requestAccess(
        uint256 _projectId,
        string memory _requesterDetails,
        string memory _juniorPublicKey
    ) public returns (uint256) {
        require(_projectId > 0 && _projectId <= projectCount, "Invalid Project ID");

        requestCount++; // Generate the auto-incrementing Request ID

        requests[requestCount] = AccessRequest(
            requestCount,
            _projectId,
            msg.sender,
            _requesterDetails,
            _juniorPublicKey,
            "", // rewrappedKey starts empty
            false,
            true
        );

        emit AccessRequested(requestCount, _projectId, msg.sender);
        return requestCount;
    }

    // ─── 6. APPROVAL PHASE (THE MODERATOR) ───────────────────────────────────

    // Step A: Moderator reads the original Master Key to unlock it locally
    function getProjectSecretForModerator(uint256 _projectId) 
        public view returns (bytes32, bytes memory) 
    {
        Project storage p = projects[_projectId];
        require(
            msg.sender == p.moderator || msg.sender == p.senior,
            "Access Denied: Only the Guide/Senior can read the Master Key."
        );
        return (p.hashedCID, p.encryptedKey);
    }

    // Step B: Moderator uploads the newly locked key specifically for the Junior
    function approveAccess(uint256 _requestId, bytes memory _newlyLockedKey) public {
        AccessRequest storage req = requests[_requestId];
        require(req.exists, "Request does not exist.");
        
        Project storage p = projects[req.projectId];
        require(msg.sender == p.moderator, "Access Denied: Only the Guide can approve.");

        req.rewrappedKey = _newlyLockedKey; // Save the key locked with Junior's Public Key
        req.isApproved = true;

        emit AccessGranted(_requestId, req.projectId, req.juniorRequester);
    }

    // ─── 7. RETRIEVAL PHASE (THE JUNIOR) ─────────────────────────────────────

    // Junior fetches their custom re-wrapped key and the IPFS CID
    function getApprovedKey(uint256 _requestId) 
        public view returns (string memory, bytes memory) 
    {
        AccessRequest storage req = requests[_requestId];
        require(req.juniorRequester == msg.sender, "Access Denied: Not your request.");
        require(req.isApproved, "Access Denied: Request is pending or rejected.");

        Project storage p = projects[req.projectId];
        
        return (p.rawCID, req.rewrappedKey);
    }
}