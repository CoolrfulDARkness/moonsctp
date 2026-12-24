///|
async fn main {
  let args = @env.args()
  let cli_args = if args.length() > 1 { args[1:].to_owned() } else { [] }
  @tunnel.run_cli(cli_args)
}
