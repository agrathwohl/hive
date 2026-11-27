defmodule Hive.Blake2b do
  @moduledoc """
  BLAKE2b with a 32-byte digest and an optional key (RFC 7693), byte-for-byte
  equal to libsodium's `crypto_generichash`, which Hypercore uses.

  OTP `:crypto` only offers unkeyed BLAKE2b-512, and BLAKE2b-512 truncated to
  32 bytes is not BLAKE2b-256 (the digest length is mixed into the initial
  state), so this is a small pure-Elixir implementation.
  """

  import Bitwise

  @mask 0xFFFFFFFFFFFFFFFF
  @out_len 32

  @iv [
    0x6A09E667F3BCC908,
    0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B,
    0xA54FF53A5F1D36F1,
    0x510E527FADE682D1,
    0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B,
    0x5BE0CD19137E2179
  ]

  @sigma {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}
  }

  @doc "32-byte BLAKE2b digest of `data`, keyed with `key` (0 to 64 bytes)."
  @spec hash(binary(), binary()) :: <<_::256>>
  def hash(data, key \\ <<>>) when is_binary(data) and byte_size(key) <= 64 do
    [h0 | rest] = @iv

    h =
      List.to_tuple([
        h0 |> bxor(0x01010000) |> bxor(byte_size(key) <<< 8) |> bxor(@out_len) | rest
      ])

    input = if key == <<>>, do: data, else: pad(key) <> data

    h = blocks(h, input, 0)
    for i <- 0..3, into: <<>>, do: <<elem(h, i)::64-little>>
  end

  defp blocks(h, <<block::binary-128, rest::binary>>, t) when rest != <<>>,
    do: blocks(compress(h, block, t + 128, false), rest, t + 128)

  defp blocks(h, last, t), do: compress(h, pad(last), t + byte_size(last), true)

  defp pad(bin), do: bin <> :binary.copy(<<0>>, 128 - byte_size(bin))

  defp compress(h, block, t, last?) do
    m = List.to_tuple(for <<w::64-little <- block>>, do: w)
    v = List.to_tuple(Tuple.to_list(h) ++ @iv)
    v = put_elem(v, 12, bxor(elem(v, 12), t &&& @mask))
    v = put_elem(v, 13, bxor(elem(v, 13), t >>> 64))
    v = if last?, do: put_elem(v, 14, bxor(elem(v, 14), @mask)), else: v

    v =
      Enum.reduce(0..11, v, fn round, v ->
        s = elem(@sigma, rem(round, 10))
        w = fn i -> elem(m, elem(s, i)) end

        v
        |> g(0, 4, 8, 12, w.(0), w.(1))
        |> g(1, 5, 9, 13, w.(2), w.(3))
        |> g(2, 6, 10, 14, w.(4), w.(5))
        |> g(3, 7, 11, 15, w.(6), w.(7))
        |> g(0, 5, 10, 15, w.(8), w.(9))
        |> g(1, 6, 11, 12, w.(10), w.(11))
        |> g(2, 7, 8, 13, w.(12), w.(13))
        |> g(3, 4, 9, 14, w.(14), w.(15))
      end)

    List.to_tuple(for i <- 0..7, do: elem(h, i) |> bxor(elem(v, i)) |> bxor(elem(v, i + 8)))
  end

  defp g(v, a, b, c, d, x, y) do
    va = elem(v, a) + elem(v, b) + x &&& @mask
    vd = ror(bxor(elem(v, d), va), 32)
    vc = elem(v, c) + vd &&& @mask
    vb = ror(bxor(elem(v, b), vc), 24)
    va = va + vb + y &&& @mask
    vd = ror(bxor(vd, va), 16)
    vc = vc + vd &&& @mask
    vb = ror(bxor(vb, vc), 63)
    v |> put_elem(a, va) |> put_elem(b, vb) |> put_elem(c, vc) |> put_elem(d, vd)
  end

  defp ror(x, n), do: (x >>> n ||| x <<< (64 - n)) &&& @mask
end
