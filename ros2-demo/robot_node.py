import rclpy
from rclpy.node import Node


def main():
    rclpy.init()
    try:
        node = Node("supply_chain_demo")
        try:
            node.get_logger().info("Supply chain demo")
        finally:
            node.destroy_node()
    finally:
        rclpy.shutdown()


if __name__ == "__main__":
    main()
