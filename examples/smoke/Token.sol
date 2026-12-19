// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// A small token, for viper's end-to-end checks.
contract Token {
    string public name;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    event Transfer(address indexed from, address indexed to, uint256 value);

    constructor(string memory name_, uint256 supply) {
        name = name_;
        totalSupply = supply;
        balanceOf[msg.sender] = supply;
        emit Transfer(address(0), msg.sender, supply);
    }

    function transfer(address to, uint256 value) external returns (bool) {
        require(balanceOf[msg.sender] >= value, "not enough tokens");
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }

    /// Dynamic types in and out, to exercise the ABI.
    function balances(address[] calldata accounts) external view returns (uint256[] memory amounts, string memory label) {
        amounts = new uint256[](accounts.length);
        for (uint256 i = 0; i < accounts.length; i++) {
            amounts[i] = balanceOf[accounts[i]];
        }
        label = name;
    }
}
