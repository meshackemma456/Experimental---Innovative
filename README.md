# 🔐 Experimental & Innovative - Hash-Based Data Integrity

🎯 **Teaching Hash-Based Data Integrity through Smart Contracts**

A Clarity smart contract that demonstrates hash-based data integrity verification on the Stacks blockchain. Store, verify, and manage data with cryptographic hash validation to ensure data hasn't been tampered with.

## ✨ Features

- 📦 **Secure Data Storage** - Store data with automatically computed hash fingerprints
- 🔍 **Integrity Verification** - Verify data hasn't been corrupted or modified
- 👥 **Access Control** - Grant/revoke read and verification permissions
- 📊 **Audit Logging** - Complete history of all integrity checks
- 🔄 **Batch Operations** - Process multiple data entries efficiently
- 🛡️ **Authorized Verifiers** - Control who can perform integrity checks
- 📋 **Data Checkpoints** - Create snapshots of multiple data entries

## 🚀 Quick Start

### Prerequisites
- [Clarinet](https://github.com/hirosystems/clarinet) installed
- Stacks wallet configured

### Installation

```bash
git clone <your-repo>
cd experimental-innovative
clarinet console
```

## 📖 Usage Guide

### 🏪 Store Data with Integrity Protection

```clarity
(contract-call? .experimental-innovative store-data 
    u"Your important data here" 
    u"Data description" 
    u1)
```

**Parameters:**
- `content`: Data to store (up to 1024 UTF-8 characters)
- `description`: Human-readable description (up to 256 ASCII characters)  
- `access-level`: Access level (0=public, 1=restricted, 2=private, 3=confidential)

### 🔍 Verify Data Integrity

```clarity
(contract-call? .experimental-innovative verify-data-integrity u1)
```

Returns `true` if data hash matches, `false` if corrupted.

### 🎯 Advanced Verification with Logging

```clarity
(contract-call? .experimental-innovative verify-and-mark-integrity u1)
```

Performs verification and logs the result for audit trails.

### 👤 Manage Access Permissions

```clarity
;; Grant read and verify permissions
(contract-call? .experimental-innovative grant-permission 
    'SP1234... u1 true true)

;; Revoke permissions
(contract-call? .experimental-innovative revoke-permission 
    'SP1234... u1)
```

### 📊 Batch Operations

```clarity
;; Store multiple data entries
(contract-call? .experimental-innovative batch-store-data 
    (list 
        {content: u"Data 1", description: u"First entry", access-level: u1}
        {content: u"Data 2", description: u"Second entry", access-level: u2}
    ))

;; Verify multiple entries
(contract-call? .experimental-innovative bulk-verify-integrity 
    (list u1 u2 u3))
```

### 🏷️ Create Data Checkpoints

```clarity
;; Create checkpoint of multiple data entries
(contract-call? .experimental-innovative create-data-checkpoint 
    (list u1 u2 u3) 
    u"Weekly backup checkpoint")
```

## 🔧 Read-Only Functions

### 📋 Get Data Information
```clarity
(contract-call? .experimental-innovative get-data-info u1)
```

### 📈 Contract Statistics
```clarity
(contract-call? .experimental-innovative get-contract-stats)
```

### 🔍 Check Permissions
```clarity
(contract-call? .experimental-innovative get-user-permissions 'SP1234... u1)
```

## 🛡️ Security Features

- **🔐 Owner Controls**: Only contract owner can authorize verifiers
- **👥 Permission System**: Granular read/verify permissions per data entry
- **⏸️ Emergency Pause**: Contract owner can pause all operations
- **📝 Audit Trail**: Complete logging of all integrity checks
- **🔒 Access Levels**: 4-tier access control system

## 🧪 Testing

```bash
# Run contract tests
clarinet test

# Check contract syntax
clarinet check

# Deploy to local testnet
clarinet integrate
```

## 🗂️ Data Structure

### Data Registry Entry
```clarity
{
    owner: principal,           ;; Data owner
    data-hash: (buff 32),      ;; Keccak256 hash of content
    timestamp: uint,           ;; Creation/update timestamp
    verified: bool,            ;; Current verification status
    access-level: uint,        ;; Access control level (0-3)
    description: (string-ascii 256)  ;; Human-readable description
}
```

### Integrity Log Entry
```clarity
{
    data-id: uint,             ;; Reference to data entry
    checker: principal,        ;; Who performed the check
    result: bool,              ;; Verification result
    timestamp: uint,           ;; When check was performed
    expected-hash: (buff 32),  ;; Expected hash value
    actual-hash: (buff 32)     ;; Computed hash value
}
```

## 🎓 Learning Objectives

This contract teaches:
- **Hash Functions**: Understanding cryptographic hashing with Keccak256
- **Data Integrity**: Detecting data corruption and tampering
- **Access Control**: Managing permissions in decentralized systems  
- **Audit Trails**: Creating immutable logs of verification attempts
- **Batch Processing**: Efficient handling of multiple operations

## 🌟 Key Concepts Demonstrated

- 🧮 **Hash Computation**: Automatic hash generation for stored data
- 🔄 **Hash Verification**: Comparing stored vs computed hashes
- 📝 **Immutable Logging**: Recording all integrity check results
- 🔑 **Authorization**: Multi-level permission system
- 🔄 **State Management**: Tracking contract state and statistics

## 📞 Error Codes

| Code | Description |
|------|-------------|
| u100 | Owner only operation |
| u101 | Data not found |
| u102 | Data already exists |
| u103 | Invalid hash |
| u104 | Unauthorized access |
| u105 | Data corrupted |
| u106 | Invalid signature |

## 🤝 Contributing

1. Fork the repository
2. Create feature branch: `git checkout -b feature/amazing-feature`
3. Commit changes: `git commit -m 'Add amazing feature'`
4. Push to branch: `git push origin feature/amazing-feature`
5. Open Pull Request

## 📄 License

MIT License - feel free to use this for learning and experimentation!

---

*Built with ❤️ for learning blockchain development and data integrity concepts*
