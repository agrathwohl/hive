defmodule Hive.HypercoreCompatTest do
  use ExUnit.Case, async: true

  alias Hive.{Blake2b, MerkleTree}

  # Expected values were produced by hypercore 11.40.5 / hypercore-crypto (libsodium).
  defp hex(bin), do: Base.encode16(bin, case: :lower)

  test "Blake2b matches libsodium crypto_generichash" do
    assert hex(Blake2b.hash("")) ==
             "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"

    assert hex(Blake2b.hash("abc")) ==
             "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"

    assert hex(Blake2b.hash(for(i <- 0..127, into: <<>>, do: <<i>>))) ==
             "c3582f71ebb2be66fa5dd750f80baae97554f3b015663c8be377cfcb2488c1d1"

    assert hex(Blake2b.hash(for(i <- 0..299, into: <<>>, do: <<rem(i, 256)>>))) ==
             "3a486e3fe3ee414853000269ac020030aeef748cb05cd62ba85939ec298ef25c"
  end

  test "key, discovery key, tree hash and signature match a Hypercore with the same key pair" do
    kp = Hiveswarm.Crypto.generate_key_pair(:binary.copy(<<7>>, 32))

    node_map =
      ["one", "two", "three"]
      |> Enum.with_index()
      |> Enum.reduce(%{}, fn {block, i}, acc ->
        nodes = MerkleTree.nodes_for_append(i, block, &Map.fetch!(acc, &1))
        Enum.into(nodes, acc, fn {fi, size, hash} -> {fi, {size, hash}} end)
      end)

    root_hash = MerkleTree.root_hash(3, &Map.fetch!(node_map, &1))
    head = MerkleTree.sign_head(3, root_hash, kp.public_key, kp.secret_key)

    assert hex(MerkleTree.key(kp.public_key)) ==
             "04dc2c70d9b3954c86f4d0ffeae59b601b9739d285d5bb1849a9f93f45d95c18"

    assert hex(MerkleTree.discovery_key(kp.public_key)) ==
             "1a5b6c22e4a4aa82b612ed68baea17a543db8ded6078040097e695b9fc40a129"

    assert hex(root_hash) == "a307b10b292c58720db1a9f49cf3113b7b8845c0c7375159b2d722bf43e80bba"

    assert hex(head.signature) ==
             "4a4a4d8fc2139e11040aea25da078b0c1acbf48e9fd980a274c7d65923ea7235" <>
               "aa9c26c21c8fa2bd6d5d6f9c6582cb007b803263469ef1882a9821afe0072905"
  end
end
