package main

import (
	"context"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

func measure(name string, work func(i uint64) uint64) {
	batch, done, sink := uint64(1), uint64(0), uint64(0)
	start := time.Now()
	for {
		for i := uint64(0); i < batch; i++ {
			sink += work(done + i)
		}
		done += batch
		nanos := uint64(time.Since(start).Nanoseconds())
		if nanos >= 1_000_000_000 {
			fmt.Println(name, done*1_000_000_000/nanos, sink%7)
			return
		}
		if nanos < 5_000_000 {
			batch *= 2
		}
	}
}

func main() {
	keyBytes := make([]byte, 32)
	for i := range keyBytes {
		keyBytes[i] = 0x46
	}
	key, _ := crypto.ToECDSA(keyBytes)
	to := common.HexToAddress("0x3535353535353535353535353535353535353535")
	word := make([]byte, 32)
	for i := range word {
		word[i] = 7
	}
	kilobyte := make([]byte, 1024)
	for i := range kilobyte {
		kilobyte[i] = 0xab
	}
	hash := crypto.Keccak256([]byte("viper"))
	signature, _ := crypto.Sign(hash, key)
	parsed, _ := abi.JSON(strings.NewReader(`[{"type":"function","name":"transfer","inputs":[{"name":"to","type":"address"},{"name":"value","type":"uint256"}],"outputs":[{"type":"bool"}]},{"type":"function","name":"balances","inputs":[],"outputs":[{"name":"amounts","type":"uint256[]"},{"name":"label","type":"string"}]}]`))
	numbers := make([]*big.Int, 10)
	for i := range numbers {
		numbers[i] = big.NewInt(int64(1000 + i))
	}
	returned, _ := parsed.Methods["balances"].Outputs.Pack(numbers, "Viper Token")
	signer := types.LatestSignerForChainID(big.NewInt(1))
	value, _ := new(big.Int).SetString("1000000000000000000", 10)

	measure("keccak256_32_bytes", func(i uint64) uint64 { word[0] = byte(i); return uint64(crypto.Keccak256(word)[0]) })
	measure("keccak256_1_kilobyte", func(i uint64) uint64 { return uint64(crypto.Keccak256(kilobyte)[0]) })
	measure("sign_transaction", func(i uint64) uint64 {
		tx, _ := types.SignNewTx(key, signer, &types.DynamicFeeTx{ChainID: big.NewInt(1), Nonce: i, GasTipCap: big.NewInt(2_000_000_000), GasFeeCap: big.NewInt(30_000_000_000), Gas: 21000, To: &to, Value: value})
		raw, _ := tx.MarshalBinary()
		return uint64(len(raw))
	})
	measure("recover_signer", func(i uint64) uint64 {
		public, _ := crypto.SigToPub(hash, signature)
		return uint64(crypto.PubkeyToAddress(*public)[0])
	})
	measure("abi_encode_call", func(i uint64) uint64 {
		data, _ := parsed.Pack("transfer", to, new(big.Int).SetUint64(i))
		return uint64(len(data))
	})
	measure("abi_decode_result", func(i uint64) uint64 {
		values, _ := parsed.Unpack("balances", returned)
		return uint64(len(values))
	})

	url := os.Getenv("VIPER_RPC")
	if url == "" {
		url = "http://127.0.0.1:8545"
	}
	client, err := ethclient.Dial(url)
	if err != nil {
		panic(err)
	}
	count := uint64(20000)
	start := time.Now()
	for i := uint64(0); i < count; i++ {
		if _, err := client.BlockNumber(context.Background()); err != nil {
			panic(err)
		}
	}
	fmt.Println("rpc_block_number", count*1_000_000_000/uint64(time.Since(start).Nanoseconds()), 0)
}
