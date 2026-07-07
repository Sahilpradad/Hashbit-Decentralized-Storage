# Blockchain & IPFS-based Academic Knowledge Transfer System

## Overview

The Blockchain & IPFS-based Academic Knowledge Transfer System is a decentralized platform designed to securely manage and share academic projects. The system combines Ethereum blockchain, IPFS, and cryptographic techniques to ensure data integrity, secure storage, and controlled access to academic resources.

## Features

- Secure project upload and sharing
- Role-Based Access Control (RBAC)
- Ethereum smart contracts for access management
- Decentralized file storage using IPFS
- AES-256-GCM file encryption
- ECIES-based secure key exchange
- PyQt5 desktop graphical user interface
- Immutable project metadata stored on blockchain

## Technology Stack

- Python
- Solidity
- Web3.py
- Ethereum
- Ganache
- IPFS (Kubo)
- PyQt5
- PyCryptodome
- ECIESPy

## System Workflow

1. User uploads an academic project.
2. The project is encrypted using AES-256-GCM.
3. The encrypted file is uploaded to IPFS.
4. The generated IPFS CID is stored on the Ethereum blockchain.
5. Junior users request access through the smart contract.
6. Guides approve or reject access requests.
7. Approved users receive the encrypted AES key using ECIES and securely retrieve the project.

## Project Structure


Blockchain-IPFS-Academic-Knowledge-Transfer-System/
│
├── HashbitV01.py
├── HashbitSmartContractV01.sol
├── public_keyGen.py
├── designs/
├── Fonts/
├── README.md
├── requirements.txt
└── .gitignore


## Future Enhancements

- Cloud deployment
- Multi-node blockchain support
- Integration with institutional authentication

## Author

Sahil Prasad