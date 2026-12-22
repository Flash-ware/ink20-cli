// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/**
 * @title Ink20MarketVault
 * @notice Non-custodial atomic Orderbook (Listings + Instant-Sell Bids) & Staker ETH Yield Vault
 *         for INK-20 inscriptions ($INKS) on Ink L2 (Chain ID 57073).
 *
 * Fee Architecture (5.00% Total):
 *   - 3.00% (300 bps) -> Immediate payout to FOUNDER_RECIPIENT
 *   - 2.00% (200 bps) -> Retained in `totalYieldPoolWei` for $INKS Corpus Node Stakers
 *   - 95.00%          -> Immediate payout to Seller
 *
 * Supports both:
 *   1. Raw canonical `data:,{"p":"ink-20","op":"list"|"unlist"|"buy",...}` calldata via `fallback()`
 *   2. Typed ABI functions for Listings, Collection Bids (`Instant Sell`), and EIP-712 ETH Yield Claims.
 */
contract Ink20MarketVault {
    uint8 public constant STATUS_NONE = 0;
    uint8 public constant STATUS_OPEN = 1;
    uint8 public constant STATUS_FILLED = 2;
    uint8 public constant STATUS_CANCELLED = 3;

    uint256 public constant FOUNDER_FEE_BPS = 300; // 3.00%
    uint256 public constant YIELD_FEE_BPS = 200;   // 2.00%
    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant MIN_PRICE_WEI = 1_000;

    address public immutable FOUNDER_RECIPIENT;
    address public settlementSigner;
    address public owner;

    bytes32 private constant HASH_BUY_PREFIX =
        keccak256('data:,{"p":"ink-20","op":"buy","id":"');
    bytes32 private constant HASH_UNLIST_PREFIX =
        keccak256('data:,{"p":"ink-20","op":"unlist","id":"');
    bytes32 private constant HASH_LIST_PREFIX =
        keccak256('data:,{"p":"ink-20","op":"list","id":"');
    bytes32 private constant HASH_TICK_SEP = keccak256('","tick":"');
    bytes32 private constant HASH_AMT_SEP = keccak256('","amt":"');
    bytes32 private constant HASH_PRICE_SEP = keccak256('","price":"');

    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant FILL_BID_TYPEHASH =
        keccak256("FillBidAuth(bytes16 bidId,address seller,uint256 deadline)");
    bytes32 public constant YIELD_CLAIM_TYPEHASH =
        keccak256("YieldClaim(address account,uint256 cumulativeEarnedWei,uint256 nonce,uint256 deadline)");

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
    }

    mapping(bytes16 => Order) private _orders;
    mapping(bytes16 => Bid) private _bids;

    mapping(address => uint256) public claimableEscrowEth;
    mapping(address => uint256) public claimedYieldWei;
    mapping(address => uint256) public yieldClaimNonce;

    uint256 public totalYieldPoolWei;
    uint256 public totalYieldClaimedWei;
    uint256 public totalVolumeWei;
    uint256 public totalTrades;

    uint256 private _locked = 1;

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
    event BidFilled(
        bytes16 indexed bidId,
        address indexed seller,
        address indexed buyer,
        uint128 tokenAmount,
        uint256 priceWei,
        uint256 founderFeeWei,
        uint256 yieldFeeWei
    );

    event YieldClaimed(address indexed account, uint256 payoutWei, uint256 cumulativeEarnedWei, uint256 nonce);
    event EscrowEthClaimed(address indexed recipient, uint256 amountWei);
    event SettlementSignerUpdated(address indexed oldSigner, address indexed newSigner);
    event OwnershipTransferred(address indexed oldOwner, address indexed newOwner);

    error InvalidCalldata();
    error NonZeroValue();
    error OrderIdAlreadyUsed();
    error OrderNotOpen();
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

    function setSettlementSigner(address newSigner) external onlyOwner {
        require(newSigner != address(0), "ZERO_SIGNER");
        emit SettlementSignerUpdated(settlementSigner, newSigner);
        settlementSigner = newSigner;
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "ZERO_OWNER");
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }

    function getOrder(bytes16 id) external view returns (address seller, uint88 priceWei, uint8 status) {
        Order memory o = _orders[id];
        return (o.seller, o.priceWei, o.status);
    }

    function getBid(bytes16 bidId)
        external
        view
        returns (address buyer, uint88 priceWei, uint8 status, uint128 tokenAmount, bytes8 ticker)
    {
        Bid memory b = _bids[bidId];
        return (b.buyer, b.priceWei, b.status, b.tokenAmount, b.ticker);
    }

    function availableYieldPoolWei() public view returns (uint256) {
        return totalYieldPoolWei - totalYieldClaimedWei;
    }

    // =========================================================================
    // 1. Typed ABI Orderbook Functions (Listings)
    // =========================================================================

    function listOrder(
        bytes16 id,
        string calldata ticker,
        uint256 amount,
        uint88 priceWei
    ) external {
        if (amount == 0) revert AmountZero();
        if (priceWei < MIN_PRICE_WEI) revert PriceOutOfBounds();
        if (_orders[id].status != STATUS_NONE) revert OrderIdAlreadyUsed();

        _orders[id] = Order({seller: msg.sender, priceWei: priceWei, status: STATUS_OPEN});
        emit OrderListed(id, msg.sender, priceWei, ticker, amount);
    }

    function unlistOrder(bytes16 id) external {
        Order memory o = _orders[id];
        if (o.status != STATUS_OPEN) revert OrderNotOpen();
        if (o.seller != msg.sender) revert NotOrderOwner();

        _orders[id].status = STATUS_CANCELLED;
        emit OrderCancelled(id, msg.sender);
    }

    function buyOrder(bytes16 id) external payable nonReentrant {
        _executeBuy(id);
    }

    // =========================================================================
    // 2. Collection / Lot Bids & Instant Sell
    // =========================================================================

    function placeBid(bytes16 bidId, bytes8 ticker, uint128 tokenAmount) external payable nonReentrant {
        if (tokenAmount == 0) revert AmountZero();
        if (msg.value < MIN_PRICE_WEI || msg.value > type(uint88).max) revert PriceOutOfBounds();
        if (_bids[bidId].status != STATUS_NONE) revert OrderIdAlreadyUsed();

        _bids[bidId] = Bid({
            buyer: msg.sender,
            priceWei: uint88(msg.value),
            status: STATUS_OPEN,
            tokenAmount: tokenAmount,
            ticker: ticker
        });

        emit BidPlaced(bidId, msg.sender, ticker, tokenAmount, msg.value);
    }

    function cancelBid(bytes16 bidId) external nonReentrant {
        Bid memory b = _bids[bidId];
        if (b.status != STATUS_OPEN) revert OrderNotOpen();
        if (b.buyer != msg.sender) revert NotOrderOwner();

        _bids[bidId].status = STATUS_CANCELLED;
        uint256 refund = uint256(b.priceWei);
        _safePushOrEscrow(msg.sender, refund);

        emit BidCancelled(bidId, msg.sender, refund);
    }

    /**
     * @notice Instant Sell: Seller fills an open ETH Bid with EIP-712 indexer balance attestation.
     */
    function fillBid(
        bytes16 bidId,
        uint256 deadline,
        bytes calldata signature
    ) external nonReentrant {
        if (block.timestamp > deadline) revert SignatureExpired();

        Bid memory b = _bids[bidId];
        if (b.status != STATUS_OPEN) revert OrderNotOpen();
        if (b.buyer == msg.sender) revert SelfTradeForbidden();

        bytes32 structHash = keccak256(abi.encode(FILL_BID_TYPEHASH, bidId, msg.sender, deadline));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
        if (_recoverSigner(digest, signature) != settlementSigner) revert InvalidSignature();

        _bids[bidId].status = STATUS_FILLED;

        uint256 gross = uint256(b.priceWei);
        (uint256 sellerPayout, uint256 founderFee, uint256 yieldFee) = _distributeTradeProceeds(msg.sender, gross);

        // Silence unused warning; sellerPayout already pushed in _distributeTradeProceeds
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
    ) external nonReentrant {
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

    function claimEscrowEth() external nonReentrant {
        uint256 amt = claimableEscrowEth[msg.sender];
        if (amt == 0) revert NothingToClaim();
        claimableEscrowEth[msg.sender] = 0;

        (bool ok, ) = msg.sender.call{value: amt}("");
        if (!ok) revert TransferFailed();

        emit EscrowEthClaimed(msg.sender, amt);
    }

    // =========================================================================
    // 4. Canonical `data:,{"p":"ink-20",...}` Calldata Fallback
    // =========================================================================

    receive() external payable {
        revert InvalidCalldata();
    }

    fallback() external payable nonReentrant {
        bytes calldata d = msg.data;
        uint256 len = d.length;
        if (len < 48 || len > 220) revert InvalidCalldata();

        // Allow stake / unstake / ragequit canonical inscriptions addressed to the Vault (0 ETH)
        if (msg.value == 0 && d[26] == "s") {
            // op = "stake" — indexed off-chain from L2 receipt
            return;
        }
        if (msg.value == 0 && d[26] == "r") {
            // op = "ragequit" — indexed off-chain from L2 receipt
            return;
        }
        if (msg.value == 0 && d[26] == "u" && len > 32 && d[28] == "s") {
            // op = "unstake" (char 28 is 's' vs 'l' in "unlist")
            return;
        }

        if (len < 71) revert InvalidCalldata();
        bytes1 opChar = d[26];
        if (opChar == "b") {
            _handleCalldataBuy(d);
        } else if (opChar == "u") {
            _handleCalldataUnlist(d);
        } else if (opChar == "l") {
            _handleCalldataList(d);
        } else {
            revert InvalidCalldata();
        }
    }

    function _handleCalldataBuy(bytes calldata d) private {
        if (d.length != 71) revert InvalidCalldata();
        if (keccak256(d[0:37]) != HASH_BUY_PREFIX) revert InvalidCalldata();
        if (d[69] != '"' || d[70] != "}") revert InvalidCalldata();

        bytes16 id = _parseHex16(d, 37);
        _executeBuy(id);
    }

    function _handleCalldataUnlist(bytes calldata d) private {
        if (msg.value != 0) revert NonZeroValue();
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
        if (msg.value != 0) revert NonZeroValue();
        if (keccak256(d[0:38]) != HASH_LIST_PREFIX) revert InvalidCalldata();

        bytes16 id = _parseHex16(d, 38);
        if (_orders[id].status != STATUS_NONE) revert OrderIdAlreadyUsed();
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

    function _executeBuy(bytes16 id) private {
        Order memory o = _orders[id];
        if (o.status != STATUS_OPEN) revert OrderNotOpen();
        if (msg.sender == o.seller) revert SelfTradeForbidden();
        if (msg.value != uint256(o.priceWei)) revert PriceMismatch();

        _orders[id].status = STATUS_FILLED;

        (, uint256 founderFee, uint256 yieldFee) = _distributeTradeProceeds(o.seller, msg.value);
        emit OrderFilled(id, o.seller, msg.sender, msg.value, founderFee, yieldFee);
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
