// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title Ink20MarketVault
 * @notice Atomic Orderbook (Listings + Instant-Sell Bids) & Staker ETH Yield Vault
 *         for INK-20 inscriptions ($INKS) on Ink L2 (Chain ID 57073).
 *
 * Fee Architecture (5.00% Total):
 *   - 3.00% (300 bps) -> Immediate payout to FOUNDER_RECIPIENT
 *   - 2.00% (200 bps) -> Retained in `totalYieldPoolWei` for $INKS Corpus Node Stakers
 *   - 95.00%          -> Immediate payout to Seller
 *
 * Security Architecture (V1.1 Hardened):
 *   1. Market Unlock Gate (`marketUnlocked`): Listings, buys, bids, and staking are strictly
 *      blocked on-chain until 100% Mint-Out (`unlockMarket()` is one-way / irreversible).
 *   2. Genesis Ticker Pinning (`"INKS"`): Only canonical `"INKS"` orders, bids, and stake ops
 *      are accepted on-chain so unindexed tickers can never trap buyer ETH.
 *   3. Zero Unbacked ETH Settlement:
 *      - Buying a listing requires `fillOrder(id, deadline, sig)` with an EIP-712 attestation
 *        proving the indexer already locked the seller's `$INKS` on-chain via `OrderListed`.
 *        Unattested raw `buy` calldata is rejected so phantom listings can never take ETH.
 *      - Instant Sell uses a deterministic two-phase lock (`commitBid` -> `fillBid`):
 *        `BidCommitted` locks the seller's tokens deterministically in the ledger (zero HTTP
 *        state required for re-indexing!), and `fillBid` binds `(bidId, seller, commitNonce, deadline)`
 *        so ETH can only be released against deterministically locked tokens.
 *   4. Internal-Call Parity: Every Vault state change (`OrderListed`, `OrderCancelled`,
 *      `OrderFilled`, `BidPlaced`, `BidCancelled`, `BidCommitted`, `BidCommitReleased`,
 *      `BidFilled`, `VaultStakeOp`, `YieldClaimed`) emits a canonical event log indexed in
 *      exact `(txIndex, logIndex)` order, so smart-contract wallets & multicalls work natively.
 *   5. Solvency & Emergency Controls:
 *      - Two-step ownership transfer (`transferOwnership` -> `acceptOwnership`).
 *      - DISCLOSURE: `withdrawYieldPool` / `withdrawUnallocatedYield` / `emergencyWithdrawAll`
 *        remain owner-gated administrative functions with accounted solvency checks.
 */
contract Ink20MarketVault {
    uint8 public constant STATUS_NONE = 0;
    uint8 public constant STATUS_OPEN = 1;
    uint8 public constant STATUS_FILLED = 2;
    uint8 public constant STATUS_CANCELLED = 3;
    uint8 public constant STATUS_COMMITTED = 4;

    uint8 public constant STAKE_OP_STAKE = 1;
    uint8 public constant STAKE_OP_UNSTAKE = 2;
    uint8 public constant STAKE_OP_RAGEQUIT = 3;

    uint256 public constant FOUNDER_FEE_BPS = 300; // 3.00%
    uint256 public constant YIELD_FEE_BPS = 200;   // 2.00%
    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant MIN_PRICE_WEI = 1_000;
    uint256 public constant BID_COMMIT_TTL = 120;  // 2 minutes

    bytes8 public constant GENESIS_TICKER_BYTES8 = bytes8("INKS");
    bytes32 private constant HASH_GENESIS_TICKER = keccak256("INKS");

    address public immutable FOUNDER_RECIPIENT;
    address public settlementSigner;
    address public owner;
    address public pendingOwner;
    bool public paused;
    bool public miningActive;
    bool public marketUnlocked;

    bytes32 private constant HASH_UNLIST_PREFIX =
        keccak256('data:,{"p":"ink-20","op":"unlist","id":"');
    bytes32 private constant HASH_LIST_PREFIX =
        keccak256('data:,{"p":"ink-20","op":"list","id":"');
    bytes32 private constant HASH_STAKE_PREFIX =
        keccak256('data:,{"p":"ink-20","op":"stake","tick":"INKS","amt":"');
    bytes32 private constant HASH_UNSTAKE_PREFIX =
        keccak256('data:,{"p":"ink-20","op":"unstake","tick":"INKS","amt":"');
    bytes32 private constant HASH_RAGEQUIT_PREFIX =
        keccak256('data:,{"p":"ink-20","op":"ragequit","tick":"INKS","amt":"');
    bytes32 private constant HASH_TICK_SEP = keccak256('","tick":"');
    bytes32 private constant HASH_AMT_SEP = keccak256('","amt":"');
    bytes32 private constant HASH_PRICE_SEP = keccak256('","price":"');

    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant FILL_ORDER_TYPEHASH =
        keccak256("FillOrderAuth(bytes16 orderId,address buyer,uint256 deadline)");
    bytes32 public constant FILL_BID_TYPEHASH =
        keccak256("FillBidAuth(bytes16 bidId,address seller,uint32 commitNonce,uint256 deadline)");
    bytes32 public constant YIELD_CLAIM_TYPEHASH =
        keccak256("YieldClaim(address account,uint256 cumulativeEarnedWei,uint256 nonce,uint256 deadline)");
    bytes32 public constant YIELD_SWEEP_TYPEHASH =
        keccak256("YieldSweep(address to,uint256 indexedTotalYieldPoolWei,uint256 outstandingLiabilitiesWei,uint256 nonce,uint256 deadline)");

    uint256 private immutable _INITIAL_CHAIN_ID;
    bytes32 private immutable _INITIAL_DOMAIN_SEPARATOR;

    struct Order {
        address seller;
        uint88 priceWei;
        uint8 status;
    }

    struct Bid {
        address buyer;
        uint88 priceWei;
        uint8 status;
        uint128 tokenAmount;
        bytes8 ticker;
        address committedSeller;
        uint40 commitExpiry;
        uint32 commitNonce;
    }

    mapping(bytes16 => Order) private _orders;
    mapping(bytes16 => Bid) private _bids;

    mapping(address => uint256) public claimableEscrowEth;
    mapping(address => uint256) public claimedYieldWei;
    mapping(address => uint256) public yieldClaimNonce;

    uint256 public totalYieldPoolWei;
    uint256 public totalYieldClaimedWei;
    uint256 public totalYieldWithdrawnWei;
    uint256 public yieldSweepNonce;
    uint256 public totalBidEscrowWei;
    uint256 public totalClaimableEscrowWei;
    uint256 public emergencyRequiredBalanceWei;
    uint256 public totalVolumeWei;
    uint256 public totalTrades;

    uint256 private _locked = 1;

    event MiningStatusChanged(bool active, uint256 indexed blockNumber, address indexed by);
    event MarketUnlocked(address indexed by);

    event OrderListed(bytes16 indexed id, address indexed seller, uint256 priceWei, string ticker, uint256 amount);
    event OrderCancelled(bytes16 indexed id, address indexed seller);
    event OrderFilled(
        bytes16 indexed id,
        address indexed seller,
        address indexed buyer,
        uint256 priceWei,
        uint256 founderFeeWei,
        uint256 yieldFeeWei
    );

    event BidPlaced(
        bytes16 indexed bidId,
        address indexed buyer,
        bytes8 ticker,
        uint128 tokenAmount,
        uint256 priceWei
    );
    event BidCancelled(bytes16 indexed bidId, address indexed buyer, uint256 refundedWei);
    event BidCommitted(
        bytes16 indexed bidId,
        address indexed seller,
        address indexed buyer,
        uint32 commitNonce,
        uint40 commitExpiry
    );
    event BidCommitReleased(
        bytes16 indexed bidId,
        address indexed prevSeller,
        uint32 commitNonce
    );
    event BidFilled(
        bytes16 indexed bidId,
        address indexed seller,
        address indexed buyer,
        uint128 tokenAmount,
        uint256 priceWei,
        uint256 founderFeeWei,
        uint256 yieldFeeWei
    );

    event VaultStakeOp(uint8 indexed opCode, address indexed account, string ticker, uint256 amount);
    event YieldClaimed(address indexed account, uint256 payoutWei, uint256 cumulativeEarnedWei, uint256 nonce);
    event YieldPoolWithdrawn(address indexed to, uint256 amountWei, bool onlyUnallocated, uint256 attestedLiabilitiesWei);
    event EmergencyWithdrawal(address indexed to, uint256 amountWei, uint256 requiredBalanceWei);
    event EmergencyFundsRestored(address indexed by, uint256 amountWei, uint256 remainingWei);
    event EscrowEthClaimed(address indexed recipient, uint256 amountWei);
    event SettlementSignerUpdated(address indexed oldSigner, address indexed newSigner);
    event OwnershipTransferred(address indexed oldOwner, address indexed newOwner);
    event OwnershipTransferStarted(address indexed currentOwner, address indexed pendingOwner);
    event Paused(address indexed by);
    event Unpaused(address indexed by);

    error InvalidCalldata();
    error InvalidTicker();
    error NonZeroValue();
    error OrderIdAlreadyUsed();
    error OrderNotOpen();
    error BidNotCommitted();
    error CommitExpired();
    error CommitNotExpired();
    error CommitNonceMismatch();
    error NotOrderOwner();
    error SelfTradeForbidden();
    error PriceMismatch();
    error PriceOutOfBounds();
    error AmountZero();
    error SignatureExpired();
    error InvalidSignature();
    error NothingToClaim();
    error InsufficientYieldPool();
    error TransferFailed();
    error Unauthorized();
    error Reentrancy();
    error ContractPaused();
    error MarketLocked();
    error AlreadyUnlocked();
    error EmergencyRecoveryRequired();

    modifier nonReentrant() {
        if (_locked != 1) revert Reentrancy();
        _locked = 2;
        _;
        _locked = 1;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert ContractPaused();
        _;
    }

    modifier whenMarketUnlocked() {
        if (!marketUnlocked) revert MarketLocked();
        _;
    }

    modifier whenSolvent() {
        if (emergencyRequiredBalanceWei != 0) revert EmergencyRecoveryRequired();
        _;
    }

    constructor(address founderRecipient_, address settlementSigner_) {
        require(founderRecipient_ != address(0), "ZERO_FOUNDER");
        require(settlementSigner_ != address(0), "ZERO_SIGNER");
        FOUNDER_RECIPIENT = founderRecipient_;
        settlementSigner = settlementSigner_;
        owner = msg.sender;

        _INITIAL_CHAIN_ID = block.chainid;
        _INITIAL_DOMAIN_SEPARATOR = _computeDomainSeparator();
    }

    function domainSeparator() public view returns (bytes32) {
        if (block.chainid == _INITIAL_CHAIN_ID) {
            return _INITIAL_DOMAIN_SEPARATOR;
        }
        return _computeDomainSeparator();
    }

    function _computeDomainSeparator() private view returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    DOMAIN_TYPEHASH,
                    keccak256(bytes("Ink20MarketVault")),
                    keccak256(bytes("1")),
                    block.chainid,
                    address(this)
                )
            );
    }

    /// @notice Owner switch to start or pause Epoch PoW mining deterministically on-chain.
    ///         Indexed via `MiningStatusChanged` logs so re-indexing replays identical state.
    function setMiningActive(bool active) external onlyOwner {
        miningActive = active;
        emit MiningStatusChanged(active, block.number, msg.sender);
    }

    /// @notice One-way unlock once 100% Mint-Out is reached. Cannot be re-locked.
    function unlockMarket() external onlyOwner {
        if (marketUnlocked) revert AlreadyUnlocked();
        marketUnlocked = true;
        emit MarketUnlocked(msg.sender);
    }

    function setSettlementSigner(address newSigner) external onlyOwner {
        require(newSigner != address(0), "ZERO_SIGNER");
        emit SettlementSignerUpdated(settlementSigner, newSigner);
        settlementSigner = newSigner;
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "ZERO_OWNER");
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert Unauthorized();
        emit OwnershipTransferred(owner, msg.sender);
        owner = msg.sender;
        pendingOwner = address(0);
    }

    function pause() external onlyOwner {
        paused = true;
        emit Paused(msg.sender);
    }

    function unpause() external onlyOwner whenSolvent {
        paused = false;
        emit Unpaused(msg.sender);
    }

    function getOrder(bytes16 id) external view returns (address seller, uint88 priceWei, uint8 status) {
        Order memory o = _orders[id];
        return (o.seller, o.priceWei, o.status);
    }

    function getBid(bytes16 bidId)
        external
        view
        returns (
            address buyer,
            uint88 priceWei,
            uint8 status,
            uint128 tokenAmount,
            bytes8 ticker,
            address committedSeller,
            uint40 commitExpiry,
            uint32 commitNonce
        )
    {
        Bid memory b = _bids[bidId];
        return (b.buyer, b.priceWei, b.status, b.tokenAmount, b.ticker, b.committedSeller, b.commitExpiry, b.commitNonce);
    }

    function availableYieldPoolWei() public view returns (uint256) {
        if (emergencyRequiredBalanceWei != 0) return 0;
        return totalYieldPoolWei - totalYieldClaimedWei - totalYieldWithdrawnWei;
    }

    function emergencyWithdrawAll(address to) external onlyOwner nonReentrant {
        require(to != address(0), "ZERO_TO");
        uint256 amount = address(this).balance;
        if (amount == 0) revert NothingToClaim();

        emergencyRequiredBalanceWei = totalYieldPoolWei - totalYieldClaimedWei - totalYieldWithdrawnWei
            + totalBidEscrowWei + totalClaimableEscrowWei;
        ++yieldSweepNonce;
        if (!paused) {
            paused = true;
            emit Paused(msg.sender);
        }
        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit EmergencyWithdrawal(to, amount, emergencyRequiredBalanceWei);
    }

    function restoreEmergencyFunds() external payable onlyOwner nonReentrant {
        uint256 required = emergencyRequiredBalanceWei;
        if (required == 0) revert NothingToClaim();
        uint256 balance = address(this).balance;
        uint256 remaining = balance < required ? required - balance : 0;
        if (remaining == 0) emergencyRequiredBalanceWei = 0;
        emit EmergencyFundsRestored(msg.sender, msg.value, remaining);
    }

    // =========================================================================
    // 0. Owner: 2% yield pool withdrawals
    // =========================================================================

    function withdrawYieldPool(address to, uint256 amountWei) external onlyOwner nonReentrant whenSolvent {
        uint256 avail = availableYieldPoolWei();
        if (amountWei == 0) amountWei = avail;
        if (amountWei == 0) revert NothingToClaim();
        if (amountWei > avail) revert InsufficientYieldPool();
        _sendYieldWithdrawal(to, amountWei, false, 0);
    }

    function withdrawUnallocatedYield(
        address to,
        uint256 indexedTotalYieldPoolWei,
        uint256 outstandingLiabilitiesWei,
        uint256 deadline,
        bytes calldata signature
    ) external onlyOwner nonReentrant whenSolvent {
        if (block.timestamp > deadline) revert SignatureExpired();

        uint256 nonce = yieldSweepNonce;
        bytes32 structHash = keccak256(abi.encode(
            YIELD_SWEEP_TYPEHASH, to, indexedTotalYieldPoolWei, outstandingLiabilitiesWei, nonce, deadline
        ));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        if (_recoverSigner(digest, signature) != settlementSigner) revert InvalidSignature();
        if (indexedTotalYieldPoolWei > totalYieldPoolWei) revert InsufficientYieldPool();
        uint256 spent = totalYieldClaimedWei + totalYieldWithdrawnWei;
        if (indexedTotalYieldPoolWei <= spent) revert NothingToClaim();
        uint256 indexedAvailable = indexedTotalYieldPoolWei - spent;
        if (indexedAvailable <= outstandingLiabilitiesWei) revert NothingToClaim();
        _sendYieldWithdrawal(to, indexedAvailable - outstandingLiabilitiesWei, true, outstandingLiabilitiesWei);
    }

    function _sendYieldWithdrawal(address to, uint256 amountWei, bool onlyUnallocated, uint256 liabilities) private {
        require(to != address(0), "ZERO_TO");
        ++yieldSweepNonce;
        totalYieldWithdrawnWei += amountWei;
        (bool ok, ) = to.call{value: amountWei}("");
        if (!ok) revert TransferFailed();
        emit YieldPoolWithdrawn(to, amountWei, onlyUnallocated, liabilities);
    }

    // =========================================================================
    // 1. Attested Listing Purchase (`fillOrder`)
    //    Unattested raw calldata `buy` is disallowed so buyers can NEVER send ETH
    //    into a phantom/unbacked listing created by a zero-balance seller.
    // =========================================================================

    function fillOrder(
        bytes16 id,
        uint256 deadline,
        bytes calldata signature
    ) external payable nonReentrant whenMarketUnlocked whenNotPaused {
        if (block.timestamp > deadline) revert SignatureExpired();

        Order memory o = _orders[id];
        if (o.status != STATUS_OPEN) revert OrderNotOpen();
        if (msg.sender == o.seller) revert SelfTradeForbidden();
        if (msg.value != uint256(o.priceWei)) revert PriceMismatch();

        bytes32 structHash = keccak256(abi.encode(FILL_ORDER_TYPEHASH, id, msg.sender, deadline));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        if (_recoverSigner(digest, signature) != settlementSigner) revert InvalidSignature();

        _orders[id].status = STATUS_FILLED;

        (, uint256 founderFee, uint256 yieldFee) = _distributeTradeProceeds(o.seller, msg.value);
        emit OrderFilled(id, o.seller, msg.sender, msg.value, founderFee, yieldFee);
    }

    // =========================================================================
    // 2. Collection / Lot Bids & Deterministic 2-Phase Instant Sell
    // =========================================================================

    function placeBid(
        bytes16 bidId,
        bytes8 ticker,
        uint128 tokenAmount
    ) external payable nonReentrant whenMarketUnlocked whenNotPaused {
        if (ticker != GENESIS_TICKER_BYTES8) revert InvalidTicker();
        if (tokenAmount == 0) revert AmountZero();
        if (msg.value < MIN_PRICE_WEI || msg.value > type(uint88).max) revert PriceOutOfBounds();
        if (_bids[bidId].status != STATUS_NONE || _orders[bidId].status != STATUS_NONE) {
            revert OrderIdAlreadyUsed();
        }

        _bids[bidId] = Bid({
            buyer: msg.sender,
            priceWei: uint88(msg.value),
            status: STATUS_OPEN,
            tokenAmount: tokenAmount,
            ticker: ticker,
            committedSeller: address(0),
            commitExpiry: 0,
            commitNonce: 0
        });
        totalBidEscrowWei += msg.value;

        emit BidPlaced(bidId, msg.sender, ticker, tokenAmount, msg.value);
    }

    function cancelBid(bytes16 bidId) external nonReentrant whenSolvent {
        Bid memory b = _bids[bidId];
        if (b.status != STATUS_OPEN) revert OrderNotOpen();
        if (b.buyer != msg.sender) revert NotOrderOwner();

        _bids[bidId].status = STATUS_CANCELLED;
        uint256 refund = uint256(b.priceWei);
        totalBidEscrowWei -= refund;
        _safePushOrEscrow(msg.sender, refund);

        emit BidCancelled(bidId, msg.sender, refund);
    }

    /**
     * @notice Phase 1 of Instant Sell: Seller commits on-chain to fill an open bid.
     *         The indexer deterministically locks the seller's `$INKS` upon seeing `BidCommitted`
     *         (no HTTP-side reservations!). ETH does not move until `fillBid` verifies the lock.
     */
    function commitBid(bytes16 bidId) external nonReentrant whenMarketUnlocked whenNotPaused {
        Bid storage b = _bids[bidId];
        if (b.status != STATUS_OPEN) revert OrderNotOpen();
        if (b.buyer == msg.sender) revert SelfTradeForbidden();

        uint32 nextNonce = b.commitNonce + 1;
        uint40 expiry = uint40(block.timestamp + BID_COMMIT_TTL);
        b.status = STATUS_COMMITTED;
        b.committedSeller = msg.sender;
        b.commitExpiry = expiry;
        b.commitNonce = nextNonce;

        emit BidCommitted(bidId, msg.sender, b.buyer, nextNonce, expiry);
    }

    /**
     * @notice Release a committed bid back to OPEN. Callable immediately by the committed seller
     *         (e.g. if they changed their mind) or by anyone once `commitExpiry` has elapsed.
     *         Because `commitNonce` increments on every commit, any outstanding FillBidAuth
     *         signature for the released commit is permanently invalidated on-chain.
     */
    function releaseBidCommit(bytes16 bidId) external nonReentrant {
        Bid storage b = _bids[bidId];
        if (b.status != STATUS_COMMITTED) revert BidNotCommitted();
        if (msg.sender != b.committedSeller && block.timestamp <= b.commitExpiry) {
            revert CommitNotExpired();
        }

        address prevSeller = b.committedSeller;
        uint32 releasedNonce = b.commitNonce;
        b.status = STATUS_OPEN;
        b.committedSeller = address(0);
        b.commitExpiry = 0;

        emit BidCommitReleased(bidId, prevSeller, releasedNonce);
    }

    /**
     * @notice Phase 2 of Instant Sell: Releases escrowed ETH after the indexer verifies
     *         that `BidCommitted` deterministically locked the seller's `$INKS` tokens.
     */
    function fillBid(
        bytes16 bidId,
        uint32 commitNonce,
        uint256 deadline,
        bytes calldata signature
    ) external nonReentrant whenMarketUnlocked whenNotPaused {
        if (block.timestamp > deadline) revert SignatureExpired();

        Bid memory b = _bids[bidId];
        if (b.status != STATUS_COMMITTED) revert BidNotCommitted();
        if (b.committedSeller != msg.sender) revert NotOrderOwner();
        if (b.commitNonce != commitNonce) revert CommitNonceMismatch();
        if (block.timestamp > b.commitExpiry) revert CommitExpired();

        bytes32 structHash = keccak256(abi.encode(FILL_BID_TYPEHASH, bidId, msg.sender, commitNonce, deadline));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        if (_recoverSigner(digest, signature) != settlementSigner) revert InvalidSignature();

        _bids[bidId].status = STATUS_FILLED;

        uint256 gross = uint256(b.priceWei);
        totalBidEscrowWei -= gross;
        (uint256 sellerPayout, uint256 founderFee, uint256 yieldFee) = _distributeTradeProceeds(msg.sender, gross);
        sellerPayout;

        emit BidFilled(bidId, msg.sender, b.buyer, b.tokenAmount, gross, founderFee, yieldFee);
    }

    // =========================================================================
    // 3. Staker ETH Yield Distribution & Escrow Claims
    // =========================================================================

    function claimYield(
        uint256 cumulativeEarnedWei,
        uint256 deadline,
        bytes calldata signature
    ) external nonReentrant whenSolvent {
        if (block.timestamp > deadline) revert SignatureExpired();

        uint256 alreadyClaimed = claimedYieldWei[msg.sender];
        if (cumulativeEarnedWei <= alreadyClaimed) revert NothingToClaim();

        uint256 payout = cumulativeEarnedWei - alreadyClaimed;
        if (payout > availableYieldPoolWei()) revert InsufficientYieldPool();

        uint256 nonce = yieldClaimNonce[msg.sender];
        bytes32 structHash = keccak256(
            abi.encode(YIELD_CLAIM_TYPEHASH, msg.sender, cumulativeEarnedWei, nonce, deadline)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        if (_recoverSigner(digest, signature) != settlementSigner) revert InvalidSignature();

        claimedYieldWei[msg.sender] = cumulativeEarnedWei;
        yieldClaimNonce[msg.sender] = nonce + 1;
        totalYieldClaimedWei += payout;

        (bool ok, ) = msg.sender.call{value: payout}("");
        if (!ok) revert TransferFailed();

        emit YieldClaimed(msg.sender, payout, cumulativeEarnedWei, nonce);
    }

    function claimEscrowEth() external nonReentrant whenSolvent {
        uint256 amt = claimableEscrowEth[msg.sender];
        if (amt == 0) revert NothingToClaim();
        claimableEscrowEth[msg.sender] = 0;
        totalClaimableEscrowWei -= amt;

        (bool ok, ) = msg.sender.call{value: amt}("");
        if (!ok) revert TransferFailed();

        emit EscrowEthClaimed(msg.sender, amt);
    }

    // =========================================================================
    // 4. Canonical `data:,{"p":"ink-20",...}` Calldata Fallback
    //    Strictly validates canonical ASCII inscriptions and emits events so
    //    BOTH EOA calls and internal contract calls are indexed identically.
    // =========================================================================

    receive() external payable {
        revert InvalidCalldata();
    }

    fallback() external payable nonReentrant {
        bytes calldata d = msg.data;
        uint256 len = d.length;
        if (len < 55 || len > 220) revert InvalidCalldata();
        if (msg.value != 0) revert NonZeroValue();

        bytes1 opChar = d[26];
        if (opChar == "l") {
            if (!marketUnlocked) revert MarketLocked();
            if (paused) revert ContractPaused();
            _handleCalldataList(d);
        } else if (opChar == "u") {
            if (len >= 74 && d[28] == "l") {
                _handleCalldataUnlist(d);
            } else {
                if (!marketUnlocked) revert MarketLocked();
                _handleCalldataStakeOp(d, STAKE_OP_UNSTAKE, HASH_UNSTAKE_PREFIX, 56);
            }
        } else if (opChar == "s") {
            if (!marketUnlocked) revert MarketLocked();
            if (paused) revert ContractPaused();
            _handleCalldataStakeOp(d, STAKE_OP_STAKE, HASH_STAKE_PREFIX, 54);
        } else if (opChar == "r") {
            if (!marketUnlocked) revert MarketLocked();
            _handleCalldataStakeOp(d, STAKE_OP_RAGEQUIT, HASH_RAGEQUIT_PREFIX, 57);
        } else {
            // NOTE: Raw calldata `op: "buy"` is intentionally rejected here.
            // Buyers must call attested `fillOrder(id, deadline, signature)` so
            // ETH can never be sent into an unbacked/phantom on-chain listing.
            revert InvalidCalldata();
        }
    }

    function _handleCalldataStakeOp(
        bytes calldata d,
        uint8 opCode,
        bytes32 expectedPrefixHash,
        uint256 prefixLen
    ) private {
        if (d.length < prefixLen + 3) revert InvalidCalldata();
        if (keccak256(d[0:prefixLen]) != expectedPrefixHash) revert InvalidCalldata();
        (uint256 amt, uint256 afterAmt) = _parsePositiveDecimal(d, prefixLen, 39, type(uint128).max);
        if (afterAmt + 2 != d.length || d[afterAmt] != '"' || d[afterAmt + 1] != "}") {
            revert InvalidCalldata();
        }
        emit VaultStakeOp(opCode, msg.sender, "INKS", amt);
    }

    function _handleCalldataUnlist(bytes calldata d) private {
        if (d.length != 74) revert InvalidCalldata();
        if (keccak256(d[0:40]) != HASH_UNLIST_PREFIX) revert InvalidCalldata();
        if (d[72] != '"' || d[73] != "}") revert InvalidCalldata();

        bytes16 id = _parseHex16(d, 40);
        Order memory o = _orders[id];
        if (o.status != STATUS_OPEN) revert OrderNotOpen();
        if (o.seller != msg.sender) revert NotOrderOwner();

        _orders[id].status = STATUS_CANCELLED;
        emit OrderCancelled(id, msg.sender);
    }

    function _handleCalldataList(bytes calldata d) private {
        if (d.length < 95) revert InvalidCalldata();
        if (keccak256(d[0:38]) != HASH_LIST_PREFIX) revert InvalidCalldata();

        bytes16 id = _parseHex16(d, 38);
        if (_orders[id].status != STATUS_NONE || _bids[id].status != STATUS_NONE) revert OrderIdAlreadyUsed();
        if (keccak256(d[70:80]) != HASH_TICK_SEP) revert InvalidCalldata();

        uint256 pos = 80;
        uint256 tickStart = pos;
        while (pos < d.length && d[pos] != '"') {
            uint8 c = uint8(d[pos]);
            bool isUpper = (c >= 0x41 && c <= 0x5a);
            bool isDigit = (c >= 0x30 && c <= 0x39);
            if (!isUpper && !isDigit) revert InvalidCalldata();
            unchecked { ++pos; }
        }
        uint256 tickLen = pos - tickStart;
        if (tickLen < 3 || tickLen > 8) revert InvalidCalldata();
        if (keccak256(d[tickStart:pos]) != HASH_GENESIS_TICKER) revert InvalidTicker();
        string memory ticker = string(d[tickStart:pos]);

        if (pos + 9 > d.length || keccak256(d[pos:pos + 9]) != HASH_AMT_SEP) revert InvalidCalldata();
        pos += 9;

        (uint256 amt, uint256 afterAmt) = _parsePositiveDecimal(d, pos, 39, type(uint128).max);
        pos = afterAmt;

        if (pos + 11 > d.length || keccak256(d[pos:pos + 11]) != HASH_PRICE_SEP) revert InvalidCalldata();
        pos += 11;

        (uint256 priceWei, uint256 afterPrice) = _parsePositiveDecimal(d, pos, 27, type(uint88).max);
        if (priceWei < MIN_PRICE_WEI) revert PriceOutOfBounds();
        if (afterPrice + 2 != d.length || d[afterPrice] != '"' || d[afterPrice + 1] != "}") {
            revert InvalidCalldata();
        }

        _orders[id] = Order({seller: msg.sender, priceWei: uint88(priceWei), status: STATUS_OPEN});
        emit OrderListed(id, msg.sender, priceWei, ticker, amt);
    }

    function _distributeTradeProceeds(
        address seller,
        uint256 grossWei
    ) private returns (uint256 sellerPayout, uint256 founderFee, uint256 yieldFee) {
        founderFee = (grossWei * FOUNDER_FEE_BPS) / BPS_DENOMINATOR;
        yieldFee = (grossWei * YIELD_FEE_BPS) / BPS_DENOMINATOR;
        sellerPayout = grossWei - founderFee - yieldFee;

        totalVolumeWei += grossWei;
        unchecked { ++totalTrades; }

        if (yieldFee > 0) {
            totalYieldPoolWei += yieldFee;
        }
        _safePushOrEscrow(seller, sellerPayout);
        if (founderFee > 0) {
            _safePushOrEscrow(FOUNDER_RECIPIENT, founderFee);
        }
    }

    function _safePushOrEscrow(address to, uint256 amount) private {
        (bool ok, ) = to.call{value: amount, gas: 35_000}("");
        if (!ok) {
            claimableEscrowEth[to] += amount;
            totalClaimableEscrowWei += amount;
        }
    }

    function _recoverSigner(bytes32 digest, bytes calldata sig) private pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(sig.offset)
            s := calldataload(add(sig.offset, 32))
            v := byte(0, calldataload(add(sig.offset, 64)))
        }
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) {
            return address(0);
        }
        if (v != 27 && v != 28) return address(0);
        return ecrecover(digest, v, r, s);
    }

    function _parseHex16(bytes calldata d, uint256 offset) private pure returns (bytes16) {
        uint128 acc = 0;
        for (uint256 i = 0; i < 32; ++i) {
            uint8 c = uint8(d[offset + i]);
            uint8 nibble;
            if (c >= 0x30 && c <= 0x39) {
                nibble = c - 0x30;
            } else if (c >= 0x61 && c <= 0x66) {
                nibble = c - 0x61 + 10;
            } else {
                revert InvalidCalldata();
            }
            acc = (acc << 4) | uint128(nibble);
        }
        return bytes16(acc);
    }

    function _parsePositiveDecimal(
        bytes calldata d,
        uint256 start,
        uint256 maxDigits,
        uint256 maxVal
    ) private pure returns (uint256 val, uint256 nextPos) {
        uint256 len = d.length;
        if (start >= len) revert InvalidCalldata();
        uint8 first = uint8(d[start]);
        if (first < 0x31 || first > 0x39) revert InvalidCalldata();

        val = uint256(first - 0x30);
        uint256 pos = start + 1;
        uint256 digits = 1;

        while (pos < len && d[pos] != '"') {
            uint8 c = uint8(d[pos]);
            if (c < 0x30 || c > 0x39) revert InvalidCalldata();
            unchecked { ++digits; }
            if (digits > maxDigits) revert InvalidCalldata();
            uint256 digit = uint256(c - 0x30);
            if (val > (maxVal - digit) / 10) revert InvalidCalldata();
            val = val * 10 + digit;
            unchecked { ++pos; }
        }
        return (val, pos);
    }
}
