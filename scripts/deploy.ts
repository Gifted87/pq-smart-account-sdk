import { ethers } from "hardhat";
import { ENTRYPOINT_V07_ADDRESS } from "../sdk";

async function main() {
  const [deployer] = await ethers.getSigners();
  const network = await ethers.provider.getNetwork();
  const entryPoint = process.env.ENTRYPOINT_ADDRESS || ENTRYPOINT_V07_ADDRESS;
  const frameRouter = process.env.FRAME_ROUTER_ADDRESS || entryPoint;
  const latticePrecompile = process.env.LATTICE_PRECOMPILE_ADDRESS || ethers.ZeroAddress;

  console.log(`Deploying @pq-aa/sdk contracts to chainId=${network.chainId} from ${deployer.address}`);

  const LeanSPHINCSVerifier = await ethers.getContractFactory("LeanSPHINCSVerifier");
  const leanVerifier = await LeanSPHINCSVerifier.deploy();
  await leanVerifier.waitForDeployment();
  const leanAddr = await leanVerifier.getAddress();

  const LatticeVerifier = await ethers.getContractFactory("LatticeVerifier");
  const latticeVerifier = await LatticeVerifier.deploy(latticePrecompile);
  await latticeVerifier.waitForDeployment();
  const latticeAddr = await latticeVerifier.getAddress();

  const HybridPQVerifier = await ethers.getContractFactory("HybridPQVerifier");
  const hybridVerifier = await HybridPQVerifier.deploy(leanAddr);
  await hybridVerifier.waitForDeployment();
  const hybridAddr = await hybridVerifier.getAddress();

  const Factory = await ethers.getContractFactory("PQSmartAccountFactory");
  const factory = await Factory.deploy(entryPoint, frameRouter);
  await factory.waitForDeployment();
  const factoryAddr = await factory.getAddress();

  console.log("\nDeployment complete:");
  console.log({
    chainId: network.chainId.toString(),
    entryPoint,
    frameRouter,
    LeanSPHINCSVerifier: leanAddr,
    LatticeVerifier: latticeAddr,
    HybridPQVerifier: hybridAddr,
    PQSmartAccountFactory: factoryAddr,
  });
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
