defmodule Hive.MixProject do
  use Mix.Project

  def project do
    [
      app: :hive,
      version: "0.1.0",
      elixir: "~> 1.18",
      start_permanent: Mix.env() == :prod,
      deps: deps()
    ]
  end

  def application do
    [
      extra_applications: [:logger, :crypto],
      mod: {Hive.Application, []}
    ]
  end

  defp deps do
    [
      # Sibling checkout for plug-n-play iteration across both repos.
      # Swap for: {:hiveswarm, git: "https://github.com/agrathwohl/hiveswarm.git", tag: "v0.1.1"}
      {:hiveswarm, path: "../hiveswarm"},
      {:stream_data, "~> 1.0", only: [:test, :dev]},
      {:ex_doc, "~> 0.30", only: :dev, runtime: false}
    ]
  end
end
